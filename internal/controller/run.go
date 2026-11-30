// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"

	agentv1 "github.com/felix-homelab/rpmgr/gen/rpmgr/agent/v1"
	rpmgrv1 "github.com/felix-homelab/rpmgr/gen/rpmgr/v1"
	"github.com/felix-homelab/rpmgr/gen/rpmgr/v1/rpmgrv1connect"
	"github.com/felix-homelab/rpmgr/internal/accounts"
	"github.com/felix-homelab/rpmgr/internal/acme"
	"github.com/felix-homelab/rpmgr/internal/api"
	"github.com/felix-homelab/rpmgr/internal/apisvc"
	"github.com/felix-homelab/rpmgr/internal/audit"
	"github.com/felix-homelab/rpmgr/internal/authz"
	"github.com/felix-homelab/rpmgr/internal/cfranges"
	"github.com/felix-homelab/rpmgr/internal/config"
	"github.com/felix-homelab/rpmgr/internal/dns/budget"
	dnsjob "github.com/felix-homelab/rpmgr/internal/dns/job"
	"github.com/felix-homelab/rpmgr/internal/dns/providers"
	"github.com/felix-homelab/rpmgr/internal/domains"
	"github.com/felix-homelab/rpmgr/internal/enroll"
	"github.com/felix-homelab/rpmgr/internal/ids"
	"github.com/felix-homelab/rpmgr/internal/installsh"
	"github.com/felix-homelab/rpmgr/internal/lease"
	"github.com/felix-homelab/rpmgr/internal/pki"
	"github.com/felix-homelab/rpmgr/internal/pki/castore"
	"github.com/felix-homelab/rpmgr/internal/proxyenv"
	"github.com/felix-homelab/rpmgr/internal/ratelimit"
	"github.com/felix-homelab/rpmgr/internal/release"
	"github.com/felix-homelab/rpmgr/internal/revlog"
	"github.com/felix-homelab/rpmgr/internal/secret"
	"github.com/felix-homelab/rpmgr/internal/settings"
	"github.com/felix-homelab/rpmgr/internal/snapshot"
	"github.com/felix-homelab/rpmgr/internal/store"
	"github.com/felix-homelab/rpmgr/internal/store/ent"
	"github.com/felix-homelab/rpmgr/internal/store/migrations"
	"github.com/felix-homelab/rpmgr/internal/telemetry"
	"github.com/felix-homelab/rpmgr/internal/update"
	"github.com/felix-homelab/rpmgr/internal/webhook"
	"github.com/felix-homelab/rpmgr/internal/websession"
	"github.com/felix-homelab/rpmgr/internal/webui"
)

// drainWait is how long a stopping controller waits after Drain for its agents to move
// (docs/03-connections.md, "Timeouts, keepalive and backoff"); a variable for tests.
var drainWait = 5 * time.Second

// noJobs keeps Run from starting its background jobs. Only tests set it (NoJobs in export_test.go),
// for a test that compares the database before and after and must see only what its own requests
// wrote.
var noJobs bool

// RunOptions configure Run.
type RunOptions struct {
	Config config.Controller
	// ConfigFile is the path Config was read from, shown in the boot settings; empty if none.
	ConfigFile string
	Version    string
	// Sources compile the agents' snapshots.
	Sources []snapshot.Source
	// ACMERoots, if set, trusts the ACME CA's TLS certificate instead of the system roots (tests).
	ACMERoots *x509.CertPool
	Getenv    func(string) string // os.Getenv
	Now       func() time.Time    // time.Now
	Logger    *slog.Logger
	// Listening, if set, is called once every listener is up.
	Listening func()
	// Listener, if set, takes the place of listen.https: all-in-one hands it the connections its
	// gateway routes to the controller, and its own control session.
	Listener net.Listener
	// Restart, if set and closed when ctx ends, makes Run say goodbye to the agents with
	// GOODBYE_REASON_RESTART instead of draining them: all-in-one hands the controller over to a
	// new process, which serves again at once.
	Restart <-chan struct{}
	// Registry, if set, receives the controller's metrics and Run serves no admin listener;
	// Readiness then gets the controller's readiness check.
	Registry  telemetry.Registry
	Readiness func(check func(context.Context) error)
	// DNSDial makes the clients of the DNS providers, for the DNS job, the API and DNS-01; nil is
	// providers.Dial, the compiled-in API (tests point it at a fake).
	DNSDial providers.Dialer
	// NoACME keeps Run from obtaining the public URL's certificate: all-in-one's init runs the
	// controller in memory only.
	NoACME bool
	// Port80, if set, receives the controller's port-80 handler (ACME HTTP-01 for the public URL,
	// then the redirect), which all-in-one's gateway serves for its own names when no route
	// serves them.
	Port80 func(http.Handler)
	// ACMEAfter, if set, holds back obtaining the public URL's certificate until it is closed:
	// all-in-one's gateway, through which the CA validates, must listen first.
	ACMEAfter <-chan struct{}
	// ReleaseSource and ReleaseRoots, if set, replace GitHub and the compiled-in root keys of the
	// release check (tests).
	ReleaseSource release.Source
	ReleaseRoots  []release.PublicKey
	// KEK, if set, is used instead of loading the boot file's: all-in-one's init passes the KEK it
	// has just obtained, as a new systemd credential is readable only inside a service.
	KEK *secret.KEK
	// SelfUpdate lets an Instance Admin update this controller over the air (D158): production
	// runs set it, tests that touch no host do not.
	SelfUpdate bool
}

// ErrNotInitialised is returned by Run for a database without an installation.
var ErrNotInitialised = errors.New("controller: the database holds no installation; run `rpmgr controller init` first")

// Run runs a controller from its boot file until ctx ends (docs/02-architecture.md,
// docs/10-operations.md): the database with its lifetime lock and migrations, the CA, the agent
// endpoint and the web server on port 443 split by name, the redirect on port 80, the public URL's
// certificate, the singleton jobs, and the admin listener. On the way out it drains its control
// sessions.
func Run(ctx context.Context, o RunOptions) error {
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	cfg := o.Config
	if err := requireHostState(cfg); err != nil {
		return err
	}
	public, err := url.Parse(cfg.PublicURL)
	if err != nil {
		return err
	}
	// The ACME CA, GitHub and a domain's HTTP token are reached through the proxy variables, as
	// the connector reads them (D93); a value that is no proxy URL stops the start.
	proxy, err := proxyenv.Requests(o.Getenv)
	if err != nil {
		return fmt.Errorf("controller: %w", err)
	}
	var health *kmsHealth
	var observe func(op, result string)
	if cfg.KEK.Source == config.KEKKMS {
		health = newKMSHealth()
		observe = health.observe
	}
	local := func(cfg config.Controller) (secret.KEK, error) {
		if o.KEK != nil && !o.KEK.IsZero() {
			return *o.KEK, nil
		}
		return loadKEK(cfg, o.Getenv)
	}
	kekw, err := openKEK(ctx, cfg, local, o.Logger, observe)
	if err != nil {
		return err
	}
	sealer, err := secret.NewSealerWith(kekw.Wrapper)
	if err != nil {
		return err
	}
	db, err := openDatabase(ctx, cfg, o.Getenv, dbOptions{Lock: true})
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	// From here on a lost lock ends the run: every context below derives from ctx, so the jobs, the
	// sessions and the requests in flight stop at once, and the database fences what is left
	// (store.ErrLockLost).
	ctx, endRun := context.WithCancelCause(ctx)
	defer endRun(nil)
	go func() {
		select {
		case <-db.LockLost():
			endRun(ErrLockLost)
		case <-ctx.Done():
		}
	}()
	// A host that adopt-state replaced is refused before anything is written: no migration, no
	// epoch, no audit entry of its own.
	if cfg.Database.Driver == "postgres" {
		if err := refuseReplacedHost(ctx, cfg, db); err != nil {
			return err
		}
	}
	if err := settleLock(ctx, db); err != nil {
		return err
	}
	dir, err := migrations.Dir(db.Dialect)
	if err != nil {
		return err
	}
	// A schema that has the fence column is claimed before the migrations, one that has not after.
	if err := store.ClaimFence(ctx, db); err != nil {
		return err
	}
	if n, err := store.Migrate(ctx, db, dir); err != nil {
		return err
	} else if n > 0 {
		o.Logger.Info("applied database migrations", "files", n)
	}
	// From here the server accepts only this controller's write transactions: a transaction of the
	// controller before it fails, however late it arrives.
	if err := store.ClaimFence(ctx, db); err != nil { // a no-op when it was claimed above
		return err
	}
	sys, err := authz.System(ctx, "controller", "rpmgr controller", audit.SystemScopes(db))
	if err != nil {
		return err
	}
	if ok, err := db.ReadClient().Instance.Query().Exist(sys); err != nil {
		return err
	} else if !ok {
		return ErrNotInitialised
	}
	if err := refuseRetired(ctx, db); err != nil {
		return err
	}
	ca, err := castore.LoadCA(sys, db, sealer, o.Now)
	if err != nil {
		return explainOpen(err)
	}
	td := ca.TrustDomain()
	stateDir := cfg.State()
	// On PostgreSQL the log and the node ID are this host's files and exist (requireHostState): a
	// host that lacks them is refused, not given new ones.
	create := cfg.Database.Driver != "postgres"
	rl, err := revlog.OpenFile(filepath.Join(stateDir, revocationLogFile), o.Now, create)
	if err != nil {
		return err
	}
	nodeID, err := nodeIdentity(filepath.Join(stateDir, nodeIDFile), create)
	if err != nil {
		return err
	}
	if cfg.Database.Driver == "postgres" {
		if err := claimHost(sys, db, nodeID); err != nil {
			return err
		}
	}
	node, err := ca.NodeCertificate(sys, db, nodeID)
	if err != nil {
		return err
	}
	holder := pki.NewHolder(node)
	sinkBackend, err := OpenRevocationSink(ctx, cfg.RevocationLog, o.Logger)
	if err != nil {
		return err
	}
	shipper := &RevocationShipper{Path: filepath.Join(stateDir, "revocations.log"), Sink: cfg.RevocationLog.Sink, Backend: sinkBackend, Replica: nodeID, Logger: o.Logger}

	// The roots of a snapshot are read in its transaction, with its revision (castore.BundleOf).
	bundleRoots := func(ctx context.Context, tx *ent.Tx) ([][]byte, error) { return castore.TrustRootsOf(ctx, tx.CAKey) }
	sessions := NewSessions(SessionsOptions{DB: db, CA: ca, Node: nodeID, Version: o.Version, Sys: sys, Now: o.Now, RevLog: rl, Sealer: sealer,
		Logger:   o.Logger,
		Compiler: &snapshot.Compiler{Sources: o.Sources, Endpoints: AgentEndpoints(cfg.PublicURL), Offer: snapshot.ReleaseOfferAt(cfg.PublicURL), Roots: bundleRoots, Log: o.Logger}})
	reg := o.Registry
	if reg == nil {
		reg = telemetry.NewRegistry()
	}
	for _, c := range shipper.Collectors() {
		if err := reg.Register(c); err != nil {
			return err
		}
	}
	if err := sessions.Register(reg); err != nil {
		return err
	}
	metrics, err := NewMetrics(reg, db, sys, o.Now)
	if err != nil {
		return err
	}
	ready := NewReadiness(db, dir, sys)
	if health != nil {
		health.probe = kekw.Probe
		ready.KMS = health
		for _, c := range health.Collectors() {
			if err := reg.Register(c); err != nil {
				return err
			}
		}
	}

	// The roots follow the CA, which reloads within a minute of a root rotation, so that agents under
	// either root of the overlap connect, and under a dropped one no longer do.
	agentTLS := pki.AgentEndpointConfigFollowing(holder, ca.RootsPool, pki.Expect{TrustDomain: td,
		Kinds: []pki.Kind{pki.KindConnector, pki.KindGateway}, Denied: sessions.Denied}, o.Now, ReauthChecks(db, sys))
	agents := NewAgentServer(agentTLS, td)
	agentv1.RegisterControlServer(agents, sessions)
	agentv1.RegisterReauthServer(agents, NewReauthService(sessions))
	enrollment := enroll.NewService(db, ca, cfg.PublicURL, o.Now)
	enrollment.RevLog, enrollment.Logger, enrollment.Denied = rl, o.Logger, sessions.ApplyDenyList
	enrollment.Refused = metrics.Refused(LimitEnrollment)
	agentv1.RegisterEnrollmentServer(agents, enrollment)

	leases := lease.New(db, nodeID, o.Now)
	acmeStore := acme.NewStorage(db, sys, sealer, leases, o.Now)
	defer acmeStore.Close()
	dnsBudget := &budget.Budget{DB: db, Now: o.Now, Observe: metrics.ProviderRequest()}
	// DNS-01 serves only the hostnames that lie in a managed zone of the route's org, so it is
	// reachable once a zone exists and changes nothing for an instance without one.
	certManager := acme.NewManager(acme.ManagerOptions{DB: db, Sys: sys, Sealer: sealer, Proxy: proxy, TrustedRoots: o.ACMERoots, Logger: o.Logger,
		DNS:     &acme.DNS01{Budget: dnsBudget, Dial: o.DNSDial, TrustDomain: td},
		Storage: acme.NewChallengeStorage(acmeStore, sessions, acme.GatewaysServing(db, sys))})
	var own *acme.Own
	if cfg.TLS.CertFile == "" && !o.NoACME && acme.Eligible(public.Hostname()) {
		if own, err = acme.NewOwn(acme.OwnOptions{DB: db, Sys: sys, Storage: acmeStore, Host: public.Hostname(),
			NoHTTP01: *cfg.Listen.HTTP == "" && o.Port80 == nil, Proxy: proxy, TrustedRoots: o.ACMERoots, Logger: o.Logger}); err != nil {
			return err
		}
		defer own.Stop()
		if err := own.Load(sys); err != nil {
			o.Logger.Warn("cannot load the public URL's stored certificate", "error", err)
		}
	}
	cert, err := newWebCert(cfg.TLS.CertFile, cfg.TLS.KeyFile, public.Hostname(), own, o.Logger)
	if err != nil {
		return err
	}
	webTLS := WebTLS(cert.GetCertificate, own != nil)
	port80 := RedirectHandler(public)
	if own != nil {
		port80 = own.HTTPHandler(port80)
	}
	if o.Port80 != nil {
		o.Port80(port80)
	}
	// The public API; its services are mounted on mux as they are added.
	// Their keys are random, sealed in the database and the same on every replica; nothing is
	// derived from the KEK (docs/04-security.md, "Secrets at rest and in logs").
	pageKey, err := settings.InstanceKey(sys, db, sealer, settings.PageTokenKey)
	if err != nil {
		return fmt.Errorf("controller: the key %s (is the KEK the one the database was sealed with?): %w", settings.PageTokenKey, err)
	}
	previewKey, err := settings.InstanceKey(sys, db, sealer, settings.PagePreviewKey)
	if err != nil {
		return fmt.Errorf("controller: the key %s (is the KEK the one the database was sealed with?): %w", settings.PagePreviewKey, err)
	}
	previews := &apisvc.PagePreviews{DB: db, Sys: sys, Key: previewKey, Now: o.Now}
	webSessions := websession.New(websession.Options{DB: db, Sys: sys, RevLog: rl, Now: o.Now, Logger: o.Logger})
	acc := accounts.New(db, sys, o.Now)
	acc.ResetLog, acc.ResetLogger = rl, o.Logger
	tokens := &accounts.Tokens{Accounts: acc, RevLog: rl, Logger: o.Logger}
	// A new rollout or upload asks the release check to run at once (D125), and so does an Instance
	// Admin's "Check now".
	mirror := &release.Mirror{Dir: filepath.Join(stateDir, "dl"), Version: o.Version, Roots: o.ReleaseRoots, Now: o.Now}
	if mirror.Roots == nil {
		mirror.Roots = release.Roots()
	}
	checks := NewReleaseChecks(mirror)
	var self *apisvc.SelfUpdate
	if o.SelfUpdate {
		self = hostUpdater(stateDir, cfg.Database.Driver, mirror, update.UpdaterInstalled)
	}
	apiServer, err := api.New(api.Options{DB: db, Sys: sys, Sealer: sealer, Resolver: api.StoreResolver(db, sys),
		OperatorsMayEnroll: api.StoreOperatorsMayEnroll(db, sys), PageKey: pageKey, Now: o.Now, Logger: o.Logger,
		Authenticator: apisvc.Credentials{Sessions: webSessions, Tokens: tokens,
			Failures: ratelimit.NewBackoff(apisvc.FreeFailures, apisvc.FirstDelay, apisvc.MaxDelay, o.Now)}, TokenStepUp: tokens.StepUpAt, Origins: origins(db, sys, public), RequireMFA: api.StoreRequireMFA(db, sys),
		RestoreReview: api.StoreRestoreReview(db, sys),
		ApplyStatus: func(ctx context.Context, org string, rev *rpmgrv1.Revision) (*rpmgrv1.ApplyStatus, error) {
			return apisvc.ApplyStatusOf(ctx, db.ReadClient(), org, store.Revision{DBEpoch: rev.GetDbEpoch(), Seq: rev.GetSeq()}, o.Now())
		}})
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("/.well-known/rpmgr/trust-bundle", enroll.TrustBundleHandlerFunc(ca.Roots))
	revocations := &apisvc.Revocations{Sys: sys, RevLog: rl, Logger: o.Logger, Denied: sessions.ApplyDenyList}
	mfa := &accounts.MFA{Accounts: acc, Sealer: sealer, RevLog: rl, Logger: o.Logger}
	relay := &apisvc.Relay{DB: db, Sys: sys, Sealer: sealer}
	auth := apisvc.NewAuth(mfa, webSessions, o.Now)
	auth.Tokens = tokens
	auth.IPLimit.OnRefuse, auth.Backoff.OnRefuse = metrics.Refused(LimitLogin), metrics.Refused(LimitAccount)
	auth.ResetLimit.OnRefuse = metrics.Refused(LimitPasswordReset)
	auth.Mail, auth.PublicURL, auth.Logger = relay, cfg.PublicURL, o.Logger
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_auth_proto.Services().ByName("AuthService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewAuthServiceHandler(auth, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_user_proto.Services().ByName("UserService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewUserServiceHandler(&apisvc.User{MFA: mfa, Sessions: webSessions,
				Issuer: "rpmgr " + public.Hostname(), API: apiServer, PublicURL: cfg.PublicURL, Backoff: auth.Backoff,
				RequireMFA: api.StoreRequireMFA(db, sys), RestoreReview: api.StoreRestoreReview(db, sys)}, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_gateway_proto.Services().ByName("GatewayService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewGatewayServiceHandler(&apisvc.Gateways{DB: db, API: apiServer, Revocations: revocations, Previews: previews, Drains: sessions, Firewalls: sessions, ControllerNames: ControllerNames(cfg.PublicURL), Now: o.Now}, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_connector_proto.Services().ByName("ConnectorService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewConnectorServiceHandler(&apisvc.Connectors{DB: db, API: apiServer, Revocations: revocations, Drains: sessions, Now: o.Now}, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_domain_proto.Services().ByName("DomainService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewDomainServiceHandler(&apisvc.Domains{DB: db, API: apiServer, Sys: sys, Now: o.Now,
				TXT: &domains.TXTVerifier{}, HTTP: &domains.HTTPVerifier{Proxy: proxy}}, opts...)
		}); err != nil {
		return err
	}
	// DNS automation (docs/15-dns.md): the providers' tokens, the managed zones and the explicit
	// names. The zones' plans are the DNS job's, so that a plan is approved as the job computes it.
	dnsProviders := &apisvc.DnsProviders{DB: db, API: apiServer, Sealer: sealer, Dial: o.DNSDial, Budget: dnsBudget, Logger: o.Logger, Now: o.Now}
	dnsJob := dnsjob.New(dnsjob.Options{DB: db, Leases: leases, Sealer: sealer, Dial: o.DNSDial, Budget: dnsBudget, TrustDomain: td,
		Reserved: DNSReserved(db, cfg.PublicURL), Now: o.Now, Logger: o.Logger, Result: metrics.SyncResult()})
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_dns_proto.Services().ByName("DnsProviderService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewDnsProviderServiceHandler(dnsProviders, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_dns_proto.Services().ByName("DnsZoneService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewDnsZoneServiceHandler(&apisvc.DnsZones{DB: db, API: apiServer, Providers: dnsProviders, Planner: dnsJob, Delegation: &domains.TXTVerifier{}, Now: o.Now}, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_dns_proto.Services().ByName("DnsNameService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewDnsNameServiceHandler(&apisvc.DnsNames{DB: db, API: apiServer}, opts...)
		}); err != nil {
		return err
	}
	webhookSender := &webhook.Sender{Proxy: proxy, Now: o.Now}
	hooks := &apisvc.Webhooks{DB: db, API: apiServer, Sealer: sealer, Sender: webhookSender, Sys: sys,
		Own: ownAddresses, Private: privateRanges(db, sys), Logger: o.Logger, Now: o.Now,
		Instance: webhook.Context{PublicURL: cfg.PublicURL, TrustDomain: td, Version: o.Version}}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_webhook_proto.Services().ByName("WebhookService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewWebhookServiceHandler(hooks, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_webhook_proto.Services().ByName("InstanceWebhookService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewInstanceWebhookServiceHandler(&apisvc.InstanceWebhooks{W: hooks}, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_status_proto.Services().ByName("StatusService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewStatusServiceHandler(&apisvc.Status{DB: db, Sys: sys, API: apiServer, Now: o.Now}, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_log_proto.Services().ByName("LogService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewLogServiceHandler(&apisvc.Logs{DB: db, Opener: sessions}, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_route_proto.Services().ByName("RouteService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewRouteServiceHandler(&apisvc.Routes{DB: db, API: apiServer, Sys: sys, Prober: sessions, Now: o.Now}, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_certificate_proto.Services().ByName("CertificateService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewCertificateServiceHandler(&apisvc.Certificates{DB: db, API: apiServer, Sealer: sealer,
				Renewer: certManager, Background: sys, Now: o.Now}, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_manifest_proto.Services().ByName("ManifestService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewManifestServiceHandler(&apisvc.Manifests{DB: db}, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_pki_proto.Services().ByName("PkiService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewPkiServiceHandler(&apisvc.Pki{DB: db, Sys: sys, Sealer: sealer, CA: ca, Now: o.Now}, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_release_proto.Services().ByName("ReleaseService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewReleaseServiceHandler(&apisvc.Releases{DB: db, Sys: sys, API: apiServer, Version: o.Version, MinAgentVersion: MinAgentVersion(o.Version), MirrorNow: checks.Wake,
				Self: self, Checks: checks, Roots: o.ReleaseRoots, Now: o.Now}, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_metrics_proto.Services().ByName("MetricsService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewMetricsServiceHandler(&apisvc.Metrics{DB: db, Now: o.Now}, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_audit_proto.Services().ByName("AuditService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewAuditServiceHandler(&apisvc.Audit{DB: db, Sys: sys, API: apiServer}, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_settings_proto.Services().ByName("SettingsService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewSettingsServiceHandler(&apisvc.Settings{DB: db, Sys: sys, Sealer: sealer, Now: o.Now, RevocationLog: shipper.Status,
				Boot: &apisvc.BootSource{Config: cfg, NodeID: nodeID, ConfigFile: o.ConfigFile, LoadedAt: o.Now(),
					PasswordFile: cfg.Database.PasswordFile, PasswordCredential: cfg.Database.PasswordCredential}}, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_audit_sink_proto.Services().ByName("AuditSinkService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewAuditSinkServiceHandler(&apisvc.AuditSinks{DB: db, API: apiServer, Sys: sys, Sealer: sealer,
				Sender: &webhook.Sender{Proxy: proxy, Now: o.Now}, Now: o.Now, Logger: o.Logger}, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_policy_proto.Services().ByName("PolicyService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewPolicyServiceHandler(&apisvc.Policies{DB: db, API: apiServer, Sys: sys}, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_enrollment_proto.Services().ByName("EnrollmentService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewEnrollmentServiceHandler(&apisvc.Enrollment{DB: db, API: apiServer, Now: o.Now,
				PublicURL: cfg.PublicURL, CurrentPin: func() string { return pki.RootPin(ca.EnrollmentRoot()) }}, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_token_proto.Services().ByName("TokenService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewTokenServiceHandler(&apisvc.Token{Tokens: tokens, API: apiServer}, opts...)
		}); err != nil {
		return err
	}
	if err := apiServer.Mount(mux, rpmgrv1.File_rpmgr_v1_org_proto.Services().ByName("OrgService"),
		func(opts ...connect.HandlerOption) (string, http.Handler) {
			return rpmgrv1connect.NewOrgServiceHandler(&apisvc.Org{Members: &accounts.Members{Accounts: acc, RevLog: rl, Logger: o.Logger}, Tokens: tokens,
				API: apiServer, PublicURL: cfg.PublicURL, Now: o.Now, Mail: relay, Logger: o.Logger}, opts...)
		}); err != nil {
		return err
	}
	ui, err := webui.Handler()
	if err != nil {
		return err
	}
	mux.Handle("/dl/", mirror.Handler())     // the controller's own release, for /install.sh (D59)
	mux.Handle(apisvc.PreviewPath, previews) // previews of gateway pages, by signed link (D136)
	mux.Handle("/install.sh", installsh.Handler(o.Version, mirror.Roots))
	mux.Handle("/", ui) // every path the API, the trust bundle and /dl/ do not take
	// The port-80 handler, with ACME's HTTP-01 answers, stays outside misdirected: it has no TLS.
	web := &http.Server{Handler: misdirected(cert.HSTS(mux)), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second,
		Protocols: webProtocols(), HTTP2: webHTTP2(), ErrorLog: slog.NewLogLogger(o.Logger.Handler(), slog.LevelDebug)}

	ln := o.Listener
	if ln == nil {
		if ln, err = net.Listen("tcp", cfg.Listen.HTTPS); err != nil {
			return err
		}
	}
	var redirect *http.Server
	var httpLn net.Listener
	if *cfg.Listen.HTTP != "" {
		if httpLn, err = net.Listen("tcp", *cfg.Listen.HTTP); err != nil {
			_ = ln.Close()
			return err
		}
		redirect = &http.Server{Handler: port80, ReadHeaderTimeout: 10 * time.Second}
	}
	split := NewSplitter(td, ln.Addr())
	if errors.Is(context.Cause(ctx), ErrLockLost) { // lost while starting
		_ = ln.Close()
		if httpLn != nil {
			_ = httpLn.Close()
		}
		return ErrLockLost
	}

	run, stop := context.WithCancel(ctx)
	defer stop()
	errs := make(chan error, 8)
	serve := func(name string, f func() error) {
		go func() {
			if err := f(); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				errs <- fmt.Errorf("controller: %s: %w", name, err)
			}
		}()
	}
	sessionsDone := make(chan struct{})
	go func() { sessions.Run(run); close(sessionsDone) }()
	// The background jobs end with jobs; Run waits for them before it closes the database.
	jobs, stopJobs := context.WithCancel(sys)
	defer stopJobs()
	var bg sync.WaitGroup
	job := func(j lease.Job, name string) {
		if noJobs {
			return
		}
		bg.Go(func() { leases.Run(jobs, j, func(err error) { o.Logger.Warn(name, "error", err) }) })
	}
	caOpts := CAOptions{DB: db, CA: ca, Sealer: sealer, Leases: leases, Now: o.Now, Logger: o.Logger, RevLog: rl}
	job(CARotation(caOpts), "CA rotation job")
	job(certManager.Job(acme.JobEvery), "ACME job")
	job(apiServer.PruneJob(api.PruneEvery), "request_id pruning job")
	job(DomainCheckJob(DomainCheckOptions{DB: db, TXT: &domains.TXTVerifier{}, HTTP: &domains.HTTPVerifier{Proxy: proxy}, Now: o.Now,
		Logger: o.Logger}), "domain check job")
	job(PurgeJob(PurgeOptions{DB: db, RevLog: rl, Logger: o.Logger, Denied: sessions.ApplyDenyList, Now: o.Now}), "agent purge job")
	cpOpts := CheckpointOptions{DB: db, CA: ca, Log: &audit.CheckpointLog{Path: filepath.Join(stateDir, "audit-checkpoints.log")},
		Leases: leases, Now: o.Now, Logger: o.Logger}
	job(CheckpointJob(cpOpts), "audit checkpoint job")
	job(RetentionJob(cpOpts), "audit retention job")
	job(RollupJob(RollupOptions{DB: db, Leases: leases, Now: o.Now, Logger: o.Logger}), "traffic rollup job")
	job(EventsJob(RollupOptions{DB: db, Leases: leases, Now: o.Now, Logger: o.Logger}), "events job")
	job(AlertJob(AlertOptions{DB: db, Leases: leases, Now: o.Now, Logger: o.Logger, RevocationLog: shipper.Status,
		ProxiedRoutes: ProxiedRoutes}), "alert job")
	job(WebhookJob(WebhookOptions{DB: db, Leases: leases, Sealer: sealer, Sender: webhookSender, Now: o.Now,
		Logger: o.Logger, Own: ownAddresses, Private: privateRanges(db, sys),
		Instance: webhook.Context{PublicURL: cfg.PublicURL, TrustDomain: td, Version: o.Version}}), "webhook job")
	job(MailJob(MailOptions{DB: db, Leases: leases, Mailer: relay, PublicURL: cfg.PublicURL, Now: o.Now, Logger: o.Logger}), "mail job")
	job(AuditSinkJob(AuditSinkOptions{DB: db, Leases: leases, Sealer: sealer, Sender: &webhook.Sender{Proxy: proxy, Now: o.Now}, Now: o.Now,
		Logger: o.Logger}), "audit sink job")
	job(CloudflareRangesJob(CloudflareRangesOptions{DB: db, Leases: leases, Now: o.Now, Logger: o.Logger,
		Client: cfranges.Client(proxy), Result: metrics.RangesResult()}), "cloudflare ranges job")
	job(dnsJob.Lease(), "dns job")
	job(DNSTokenJob(DNSTokenOptions{DB: db, Leases: leases, Sealer: sealer, Dial: o.DNSDial, Delegation: &domains.TXTVerifier{}, Now: o.Now, Logger: o.Logger}), "dns token job")
	job(RolloutJob(RolloutOptions{DB: db, Now: o.Now, Logger: o.Logger}), "rollout job")
	bg.Go(func() { ReloadCA(jobs, caOpts) })
	bg.Go(func() { shipper.Run(jobs) })
	bg.Go(func() {
		ReleaseCheck(jobs, ReleaseCheckOptions{DB: db, Mirror: mirror, Source: releaseSource(o.ReleaseSource), Lister: releaseLister(o.ReleaseSource), Proxy: proxy,
			Wake: checks.Wakes(), Checks: checks, Logger: o.Logger})
	})
	bg.Go(func() {
		RenewNodeCertificate(jobs, NodeCertOptions{CA: ca, DB: db, Sys: sys, NodeID: nodeID, Holder: holder, Now: o.Now, Logger: o.Logger})
	})
	serve("agent endpoint", func() error { return agents.Serve(split.Agents()) })
	serve("web server", func() error {
		return web.Serve(tls.NewListener(split.Web(), webTLS))
	})
	serve("port 443", func() error { return split.Serve(ln) })
	if redirect != nil {
		serve("port 80", func() error { return redirect.Serve(httpLn) })
	}
	if own != nil {
		go func() {
			if o.ACMEAfter != nil {
				select {
				case <-o.ACMEAfter:
				case <-run.Done():
					return
				}
			}
			if err := own.Manage(run); err != nil {
				o.Logger.Warn("cannot obtain the public URL's certificate with ACME", "error", err)
			}
		}()
	}
	var admin sync.WaitGroup
	if o.Registry == nil {
		admin.Go(func() {
			if err := telemetry.ServeAdmin(run, cfg.Listen.Admin, reg, ready.Ready); err != nil {
				errs <- fmt.Errorf("controller: admin listener: %w", err)
			}
		})
	} else if o.Readiness != nil {
		o.Readiness(ready.Ready)
	}
	o.Logger.Info("controller running", "trust_domain", td, "node", nodeID, "https", ln.Addr().String(), "public_url", cfg.PublicURL)
	if o.Listening != nil {
		o.Listening()
	}

	var result error
	select {
	case <-ctx.Done():
		if errors.Is(context.Cause(ctx), ErrLockLost) {
			result = ErrLockLost
		}
	case result = <-errs:
	}
	if errors.Is(result, ErrLockLost) || errors.Is(context.Cause(ctx), ErrLockLost) {
		// Another controller may hold the database: no drain, no final checkpoint, nothing that
		// waits. The listeners close, the connections are cut and the jobs stop.
		_ = ln.Close()
		if httpLn != nil {
			_ = redirect.Close()
		}
		agents.Stop()
		_ = web.Close()
		stop()
		<-sessionsDone
		stopJobs()
		bg.Wait()
		admin.Wait()
		return ErrLockLost
	}
	// Drain: agents move to another endpoint, then the servers stop.
	select {
	case <-o.Restart:
		sessions.Restart()
	default:
		sessions.Drain(time.Now().Add(drainWait))
	}
	waitUntil := time.Now().Add(drainWait)
	for time.Now().Before(waitUntil) && len(sessions.Connected()) > 0 {
		time.Sleep(100 * time.Millisecond)
	}
	_ = ln.Close()
	if httpLn != nil {
		_ = redirect.Close()
	}
	stopped := make(chan struct{})
	go func() { agents.GracefulStop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(drainWait):
		agents.Stop()
	}
	shut, cancel := context.WithTimeout(context.Background(), drainWait)
	defer cancel()
	_ = web.Shutdown(shut)
	// The last requests are recorded; a checkpoint covers them.
	if err := FinalCheckpoints(context.WithoutCancel(sys), cpOpts); err != nil {
		o.Logger.Error("cannot write the final audit checkpoints", "error", err)
	}
	stop()
	<-sessionsDone
	stopJobs()
	bg.Wait()
	admin.Wait() // the admin listener is closed: its address is free again once Run returns
	return result
}

// AgentEndpoints returns the snapshots' controller endpoints (snapshot.Compiler.Endpoints): those
// of the instance settings, or publicURL alone while they list none, as enrollment gives them
// (docs/03-connections.md, "Reaching a private controller").
func AgentEndpoints(publicURL string) func(ctx context.Context, tx *ent.Tx) ([]string, error) {
	return func(ctx context.Context, tx *ent.Tx) ([]string, error) {
		inst, _, err := settings.Instance(ctx, tx.Client())
		if err != nil {
			return nil, err
		}
		return settings.ControllerEndpoints(inst, publicURL), nil
	}
}

// ControllerNames returns the host names of the controller: its public URL's and those of the
// endpoints it advertises to agents. A DNS target never points at them (docs/15-dns.md,
// "Publication rules").
func ControllerNames(publicURL string) func(ctx context.Context, tx *ent.Tx) ([]string, error) {
	endpoints := AgentEndpoints(publicURL)
	return func(ctx context.Context, tx *ent.Tx) ([]string, error) {
		eps, err := endpoints(ctx, tx)
		if err != nil {
			return nil, err
		}
		names := []string{apisvc.HostOf(publicURL)}
		for _, ep := range eps {
			names = append(names, apisvc.HostOf(ep))
		}
		return names, nil
	}
}

// privateRanges returns the ranges webhook receivers of orgs may reach, as the instance settings
// list them now.
func privateRanges(db *store.DB, sys context.Context) func(context.Context) ([]netip.Prefix, error) {
	return func(context.Context) ([]netip.Prefix, error) {
		inst, _, err := settings.Instance(sys, db.ReadClient())
		if err != nil {
			return nil, err
		}
		return settings.PrivateRanges(inst), nil
	}
}

// origins returns the origins a browser may call the API from: the public URL's and those of its
// aliases in the instance settings.
func origins(db *store.DB, sys context.Context, public *url.URL) func(context.Context) ([]string, error) {
	own := public.Scheme + "://" + public.Host
	return func(context.Context) ([]string, error) {
		inst, _, err := settings.Instance(sys, db.ReadClient())
		if err != nil {
			return nil, err
		}
		out := []string{own}
		for _, a := range inst.GetPublicUrlAliases() {
			if u, err := url.Parse(a); err == nil && u.Host != "" {
				out = append(out, u.Scheme+"://"+u.Host)
			}
		}
		return out, nil
	}
}

// loadKEK loads the KEK the boot file names; Run never creates one.
func loadKEK(cfg config.Controller, getenv func(string) string) (secret.KEK, error) {
	switch cfg.KEK.Source {
	case config.KEKFile:
		return secret.LoadKEKFile(cfg.KEK.Path)
	case config.KEKSystemdCredential:
		return secret.LoadSystemdCredential(cfg.KEK.Name, getenv)
	}
	return secret.KEK{}, fmt.Errorf("controller: kek.source %q", cfg.KEK.Source)
}

// nodeIdentity returns this replica's node ID, kept in path so that a restart presents the same
// identity; the first start creates it.
func nodeIdentity(path string, create bool) (string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: in the configured state directory
	if err == nil {
		id := strings.TrimSpace(string(b))
		if !ids.Valid("ctn", id) {
			return "", fmt.Errorf("controller: %s does not hold a node ID", path)
		}
		return id, nil
	}
	if !errors.Is(err, os.ErrNotExist) || !create {
		return "", err
	}
	id := ids.New("ctn")
	if err := writeNew(path, []byte(id+"\n"), 0o600); err != nil {
		return "", err
	}
	return id, nil
}

// RedirectHandler sends every plain-HTTP request to the same path on the public URL; all-in-one's
// gateway uses it for the controller's own names when no route serves them.
func RedirectHandler(public *url.URL) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := *public
		target.Path, target.RawQuery = r.URL.Path, r.URL.RawQuery
		// Only the path and query come from the request; the host is the public URL's.
		http.Redirect(w, r, target.String(), http.StatusMovedPermanently) //nolint:gosec // G710: see above
	})
}
