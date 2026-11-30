// SPDX-License-Identifier: Apache-2.0

package controller_test

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/felix-homelab/rpmgr/internal/audit"
	"github.com/felix-homelab/rpmgr/internal/controller"
	"github.com/felix-homelab/rpmgr/internal/enroll"
	"github.com/felix-homelab/rpmgr/internal/ids"
	"github.com/felix-homelab/rpmgr/internal/pki"
	"github.com/felix-homelab/rpmgr/internal/pki/castore"
	"github.com/felix-homelab/rpmgr/internal/revlog"
	"github.com/felix-homelab/rpmgr/internal/store"
	"github.com/felix-homelab/rpmgr/internal/store/ent"
	"github.com/felix-homelab/rpmgr/internal/store/ent/auditentry"
	"github.com/felix-homelab/rpmgr/internal/store/ent/cakey"
	"github.com/felix-homelab/rpmgr/internal/store/ent/enrollmenttoken"
	"github.com/felix-homelab/rpmgr/internal/store/ent/issuedcertificate"
	"github.com/felix-homelab/rpmgr/internal/store/storetest"
	"github.com/felix-homelab/rpmgr/internal/token"
)

// fleet is what seedFleet records in a host's database: agents of each kind and certificates in each state.
type fleet struct {
	org                  string
	gateway, connector   string // the agents that get a token
	builtInGateway       string
	builtInConn, ephConn string
	goneConn             string
	liveCert, expired    string // serials of an unrevoked certificate and an expired one
	revokedCert          string
	unusedToken          string // the ID of an enrollment token nobody has used
}

// seedFleet records agents and certificates in the database of h, which holds no controller.
func seedFleet(t *testing.T, h host) fleet {
	t.Helper()
	ctx := context.Background()
	db, err := store.OpenSQLite(ctx, h.db, store.SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	sys := storetest.SystemCtx(t)
	now := time.Now()
	f := fleet{org: storetest.Org(t, db, "org-a")}
	err = store.WriteTx(sys, db, func(tx *ent.Tx) error {
		grp := tx.GatewayGroup.Create().SetOrgID(f.org).SetName("edge").SaveX(sys)
		gw := tx.Gateway.Create().SetOrgID(f.org).SetGatewayGroupID(grp.ID).SetName("gw-1").SetTunnelEndpoints([]string{"gw.example.com:443"}).SaveX(sys)
		f.gateway = gw.ID
		f.builtInGateway = tx.Gateway.Create().SetOrgID(f.org).SetGatewayGroupID(grp.ID).SetName("gw-2").SetTunnelEndpoints([]string{"x:1"}).
			SetBuiltIn(true).SaveX(sys).ID
		con := func(name string, set func(*ent.ConnectorCreate)) string {
			id := ids.New("con")
			c := tx.Connector.Create().SetID(id).SetOrgID(f.org).SetName(name).SetSpiffeID("spiffe://x/" + id).SetPubkeySha256("00")
			if set != nil {
				set(c)
			}
			c.ExecX(sys)
			return id
		}
		f.connector = con("site-a", nil)
		f.builtInConn = con("local", func(c *ent.ConnectorCreate) { c.SetBuiltIn(true) })
		f.ephConn = con("job-1", func(c *ent.ConnectorCreate) { c.SetEphemeral(true) })
		f.goneConn = con("old", func(c *ent.ConnectorCreate) { c.SetDecommissionedAt(now.Add(-time.Hour)) })
		cert := func(notAfter time.Time, revoked bool) string {
			id := ids.New("ser")
			c := tx.IssuedCertificate.Create().SetID(id).SetOrgID(f.org).SetSubjectType("connector").SetSubjectID(f.connector).
				SetSpiffeID("spiffe://x/" + f.connector).SetPubkeySha256("00").SetNotBefore(now.Add(-48 * time.Hour)).SetNotAfter(notAfter)
			if revoked {
				c.SetRevokedAt(now.Add(-time.Hour)).SetRevocationReason("key_compromise")
			}
			c.ExecX(sys)
			return id
		}
		f.liveCert, f.expired, f.revokedCert = cert(now.Add(time.Hour), false), cert(now.Add(-time.Hour), false), cert(now.Add(time.Hour), true)
		tok, err := token.New(token.Enrollment)
		if err != nil {
			return err
		}
		f.unusedToken = tx.EnrollmentToken.Create().SetOrgID(f.org).SetRole("connector").SetTokenHash(token.Hash(tok)).
			SetExpiresAt(now.Add(time.Hour)).SetCreatedBy("usr_x").SaveX(sys).ID
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// caRows reads the CA's keys of the database of h: how many each status holds, and how many of the key
// columns still hold a sealed key.
func caRows(t *testing.T, h host) (status map[cakey.Status]int, sealed int) {
	t.Helper()
	db, err := store.OpenSQLite(context.Background(), h.db, store.SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	status = map[cakey.Status]int{}
	for _, r := range db.Client().CAKey.Query().AllX(storetest.SystemCtx(t)) {
		status[r.Status]++
		if r.KeyEnc != nil && len(*r.KeyEnc) > 0 {
			sealed++
		}
	}
	return status, sealed
}

// compromiseState is what a replacement changes or leaves: the CA's keys, the revoked certificates and the
// enrollment tokens, as one comparable string.
func compromiseState(t *testing.T, h host) string {
	t.Helper()
	db, err := store.OpenSQLite(context.Background(), h.db, store.SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	sys := storetest.SystemCtx(t)
	var b strings.Builder
	for _, r := range db.Client().CAKey.Query().Order(ent.Asc(cakey.FieldID)).AllX(sys) {
		b.WriteString(r.ID + string(r.Status) + "|")
	}
	b.WriteString(strings.Repeat("c", db.Client().IssuedCertificate.Query().Where(issuedcertificate.RevokedAtNotNil()).CountX(sys)))
	b.WriteString(strings.Repeat("t", db.Client().EnrollmentToken.Query().CountX(sys)))
	b.WriteString(strings.Repeat("u", db.Client().EnrollmentToken.Query().Where(enrollmenttoken.RevokedAtIsNil()).CountX(sys)))
	return b.String()
}

func compromiseOpts(h host, out string) controller.CompromiseOptions {
	return controller.CompromiseOptions{ConfigPath: h.cfg, TokensOut: out, Getenv: noEnv}
}

// TestReplaceCompromisedRoot: the replacement ends every old CA key and wipes its sealed key, makes new
// active keys in the same trust domain, revokes every unexpired certificate that was not revoked (and
// touches no other), invalidates the unused token, writes one token per connector and gateway that is
// not built in, ephemeral or decommissioned into a file of mode 0600, records the audit entry of every
// chain with a checkpoint of the new key, logs the marker last, and leaves no token anywhere but the file.
func TestReplaceCompromisedRoot(t *testing.T) {
	ctx := context.Background()
	h, init := initHost(t)
	f := seedFleet(t, h)
	seedAudit(t, h, f.org)
	out := filepath.Join(t.TempDir(), "tokens")
	res, err := controller.ReplaceCompromisedRoot(ctx, compromiseOpts(h, out))
	if err != nil {
		t.Fatal(err)
	}
	if res.Pin == "" || res.Pin == init.RootPin {
		t.Fatalf("pin %q, old %q: want a new one", res.Pin, init.RootPin)
	}
	if res.Keys != 4 || res.Certificates != 1 || res.InvalidatedTokens != 1 || res.Connectors != 1 || res.Gateways != 1 || res.Skipped != 3 {
		t.Fatalf("result %+v", res)
	}

	status, sealed := caRows(t, h)
	if status[cakey.StatusCompromised] != 4 || status[cakey.StatusActive] != 4 || len(status) != 2 || sealed != 4 {
		t.Fatalf("CA keys by status %v, %d sealed: want 4 compromised and wiped, 4 active and sealed", status, sealed)
	}
	if st, err := controller.CAStatus(ctx, h.cfg); err != nil || st.GetRootPin() != res.Pin {
		t.Fatalf("status pin %q, %v; want the new root's", st.GetRootPin(), err)
	}

	db, err := store.OpenSQLite(ctx, h.db, store.SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	sys := storetest.SystemCtx(t)
	cert := func(id string) *ent.IssuedCertificate { return db.Client().IssuedCertificate.GetX(sys, id) }
	if c := cert(f.liveCert); c.RevokedAt == nil || c.RevocationReason != castore.ReasonCACompromised {
		t.Errorf("the live certificate: %+v", c)
	}
	if c := cert(f.expired); c.RevokedAt != nil {
		t.Errorf("an expired certificate was revoked: %+v", c)
	}
	if c := cert(f.revokedCert); c.RevocationReason != "key_compromise" {
		t.Errorf("a certificate revoked before lost its reason: %+v", c)
	}
	if db.Client().EnrollmentToken.GetX(sys, f.unusedToken).RevokedAt == nil {
		t.Error("the unused token was not invalidated")
	}

	// The tokens file: mode 0600, one line per connector and gateway, each a valid single-use token bound
	// to its agent, no other token.
	st, err := os.Stat(out)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("tokens file: %v, %v", st, err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var toks []string
	bound := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.HasPrefix(l, "#") {
			continue
		}
		fs := strings.Split(l, "\t")
		if len(fs) != 5 || !strings.HasPrefix(fs[4], "rpmgr_enr_") {
			t.Fatalf("line %q", l)
		}
		bound[fs[0]+" "+fs[2]] = fs[4]
		toks = append(toks, fs[4])
	}
	if len(toks) != 2 || bound["gateway "+f.gateway] == "" || bound["connector "+f.connector] == "" {
		t.Fatalf("tokens of %v", bound)
	}
	for _, tok := range toks {
		row := db.Client().EnrollmentToken.Query().Where(enrollmenttoken.TokenHash(token.Hash(tok))).OnlyX(sys)
		if row.RevokedAt != nil || row.UseCount != 0 || row.MaxUses == nil || *row.MaxUses != 1 || row.Ephemeral || row.BuiltIn || row.CreatedBy != "local-cli" ||
			row.ExpiresAt.Sub(time.Now().Add(controller.DefaultCompromiseTokenTTL)).Abs() > time.Minute {
			t.Errorf("token row %+v: want a fresh single-use token that lasts the default", row)
		}
		if (row.GatewayID == nil) == (row.ConnectorID == nil) {
			t.Errorf("a token bound to neither one agent nor both: %+v", row)
		}
	}
	// No token is in the database, the revocation log, the audit log or the result: only hashes are stored.
	dbFile, err := os.ReadFile(h.db)
	if err != nil {
		t.Fatal(err)
	}
	logFile, err := os.ReadFile(filepath.Join(filepath.Dir(h.db), "revocations.log"))
	if err != nil {
		t.Fatal(err)
	}
	audits := ""
	for _, e := range db.Client().AuditEntry.Query().AllX(sys) {
		audits += e.Reason + e.Diff + e.TargetID
	}
	for _, tok := range toks {
		for what, hay := range map[string]string{"database": string(dbFile), "revocation log": string(logFile), "audit log": audits, "result": res.Pin + strings.Join(res.Warnings, "")} {
			if strings.Contains(hay, tok) {
				t.Errorf("a token is in the %s", what)
			}
		}
	}

	// The audit entry is in the instance chain and the org's, a row of root_compromises holds each seq, and a
	// checkpoint of the new key sits at each entry, so that the history before it is anchored under a key that
	// did not leak.
	newKey := db.Client().CAKey.Query().Where(cakey.KindEQ(cakey.KindAuditCheckpoint), cakey.StatusEQ(cakey.StatusActive)).OnlyX(sys)
	newCert, err := x509.ParseCertificate(newKey.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	entries := db.Client().AuditEntry.Query().Where(auditentry.Action(audit.ActionRootCompromised)).AllX(sys)
	if len(entries) != 2 || db.Client().RootCompromise.Query().CountX(sys) != 2 {
		t.Fatalf("%d audit entries and %d cutoffs of the replacement, want one of each per chain", len(entries), db.Client().RootCompromise.Query().CountX(sys))
	}
	for _, rc := range db.Client().RootCompromise.Query().AllX(sys) {
		org := ""
		if rc.Chain != audit.InstanceChain {
			org = rc.Chain
		}
		var cps []audit.Checkpoint
		if err := store.ReadTx(sys, db, func(tx *ent.Tx, _ store.Revision) error {
			var err error
			cps, err = audit.CheckpointsAfter(sys, tx, org, rc.Seq-1, 10)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if len(cps) != 1 || cps[0].Seq != rc.Seq || cps[0].KeyID != pki.KeyID(newCert) {
			t.Errorf("chain %s: checkpoints from the entry at seq %d: %+v, want one of the new key", rc.Chain, rc.Seq, cps)
		}
	}
	if n := db.Client().AuditEntry.Query().Where(auditentry.ActorID("local-cli")).CountX(sys); n == 0 {
		t.Error("no audit entry of local-cli")
	}

	// `ca status` warns of the agents that have not enrolled again, until each holds a certificate that is valid.
	warns, err := controller.CAStatusWarnings(ctx, h.cfg)
	if err != nil || len(warns) != 1 || !strings.Contains(warns[0], "2 connector(s) and gateway(s) have not enrolled again") ||
		!strings.Contains(warns[0], f.gateway) || !strings.Contains(warns[0], f.connector) {
		t.Fatalf("status warnings %q, %v", warns, err)
	}
	for _, id := range []string{f.gateway, f.connector} {
		typ := map[bool]string{true: "gateway", false: "connector"}[id == f.gateway]
		db.Client().IssuedCertificate.Create().SetID(ids.New("ser")).SetOrgID(f.org).SetSubjectType(issuedcertificate.SubjectType(typ)).SetSubjectID(id).
			SetSpiffeID("spiffe://x/" + id).SetPubkeySha256("00").SetNotBefore(time.Now()).SetNotAfter(time.Now().Add(time.Hour)).ExecX(sys)
	}
	if warns, err := controller.CAStatusWarnings(ctx, h.cfg); err != nil || len(warns) != 0 {
		t.Fatalf("status warnings after both enrolled again: %q, %v", warns, err)
	}

	// The marker is logged for each root that was in service, naming the new root.
	marks := rootMarkers(t, filepath.Join(filepath.Dir(h.db), "revocations.log"))
	if len(marks) != 1 || marks[0].Kind != revlog.RootCompromised || marks[0].Subject == "" || marks[0].Detail == "" || marks[0].Subject == marks[0].Detail {
		t.Fatalf("markers %+v", marks)
	}
	if want := pki.PublicKeyHash(db.Client().CAKey.Query().Where(cakey.StatusEQ(cakey.StatusActive), cakey.KindEQ(cakey.KindRoot)).OnlyX(sys).PublicKey); marks[0].Detail != want {
		t.Errorf("the marker names %s as the new root, want %s", marks[0].Detail, want)
	}
}

// TestReplaceCompromisedRoot_Refusals: a replacement that is refused changes nothing: no tokens file, an
// existing one, a lifetime beyond the longest, and a controller that runs.
func TestReplaceCompromisedRoot_Refusals(t *testing.T) {
	ctx := context.Background()
	h, _ := initHost(t)
	seedFleet(t, h)
	before := compromiseState(t, h)
	dir := t.TempDir()
	existing := filepath.Join(dir, "tokens")
	if err := os.WriteFile(existing, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	long := compromiseOpts(h, filepath.Join(dir, "long"))
	long.TokenTTL = enroll.MaxTokenTTL + time.Hour
	neg := compromiseOpts(h, filepath.Join(dir, "neg"))
	neg.TokenTTL = -time.Hour
	for name, o := range map[string]controller.CompromiseOptions{
		"no file":        compromiseOpts(h, ""),
		"existing file":  compromiseOpts(h, existing),
		"no directory":   compromiseOpts(h, filepath.Join(dir, "missing", "tokens")),
		"too long":       long,
		"negative":       neg,
		"another config": {ConfigPath: filepath.Join(dir, "none.yaml"), TokensOut: filepath.Join(dir, "x"), Getenv: noEnv},
	} {
		if _, err := controller.ReplaceCompromisedRoot(ctx, o); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if b, err := os.ReadFile(existing); err != nil || string(b) != "keep me" {
		t.Errorf("the existing file: %q, %v", b, err)
	}
	for _, n := range []string{"long", "neg", "x", "missing"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
			t.Errorf("%s was created by a refused run", n)
		}
	}
	// A running controller holds the lock.
	unlock, err := store.HoldLock(h.db)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "running")
	_, err = controller.ReplaceCompromisedRoot(ctx, compromiseOpts(h, out))
	_ = unlock()
	if !errors.Is(err, controller.ErrStopController) {
		t.Fatalf("with a controller running: %v, want ErrStopController", err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a file was written beside a running controller")
	}
	if after := compromiseState(t, h); after != before {
		t.Fatalf("a refused run changed the state:\n%s\n%s", before, after)
	}
	if marks := rootMarkers(t, filepath.Join(filepath.Dir(h.db), "revocations.log")); len(marks) != 0 {
		t.Fatalf("a refused run logged markers %+v", marks)
	}
}

// TestReplaceCompromisedRoot_RestoreRefusesOlderArchives: a backup from before the replacement would bring
// the compromised root back as the issuing one, so the restore refuses it and changes nothing, whether the
// marker is in the log given or only the host's; a backup taken after restores. A second replacement makes
// the first one's backup refuse too.
func TestReplaceCompromisedRoot_RestoreRefusesOlderArchives(t *testing.T) {
	ctx := context.Background()
	h, _ := initHost(t)
	seedFleet(t, h)
	before := backupOf(t, h)
	if _, err := controller.ReplaceCompromisedRoot(ctx, compromiseOpts(h, filepath.Join(t.TempDir(), "tokens"))); err != nil {
		t.Fatal(err)
	}
	after := backupOf(t, h)
	state := compromiseState(t, h)
	_, err := controller.Restore(ctx, controller.RestoreOptions{ConfigPath: h.cfg, Archive: before})
	if !errors.Is(err, controller.ErrOlderThanRootChange) || !strings.Contains(err.Error(), "compromised") {
		t.Fatalf("a restore from before the replacement = %v", err)
	}
	if got := compromiseState(t, h); got != state {
		t.Fatalf("the refused restore changed the state")
	}
	// A log given with --revocation-log that lacks the marker, as a sink that has not been shipped to yet,
	// does not hide the host's own: the archive is refused all the same.
	source := filepath.Join(t.TempDir(), "other.log")
	if _, err := revlog.Open(source, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := controller.Restore(ctx, controller.RestoreOptions{ConfigPath: h.cfg, Archive: before, RevocationLogs: []string{source}}); !errors.Is(err, controller.ErrOlderThanRootChange) {
		t.Fatalf("a restore with a source that lacks the marker = %v", err)
	}
	if got := compromiseState(t, h); got != state {
		t.Fatalf("the refused restore with a source changed the state")
	}
	if _, err := controller.Restore(ctx, controller.RestoreOptions{ConfigPath: h.cfg, Archive: after}); err != nil {
		t.Fatalf("a restore from after it: %v", err)
	}
	// The restored database still holds the compromised keys as such and issues under the new root alone.
	if status, sealed := caRows(t, h); status[cakey.StatusCompromised] != 4 || status[cakey.StatusActive] != 4 || sealed != 4 {
		t.Fatalf("after the restore: %v, %d sealed", status, sealed)
	}
	// A second replacement, of the new root, and a restore of the archive taken between the two.
	if _, err := controller.ReplaceCompromisedRoot(ctx, compromiseOpts(h, filepath.Join(t.TempDir(), "tokens2"))); err != nil {
		t.Fatal(err)
	}
	_, err = controller.Restore(ctx, controller.RestoreOptions{ConfigPath: h.cfg, Archive: after})
	if !errors.Is(err, controller.ErrOlderThanRootChange) {
		t.Fatalf("a restore from between two replacements = %v", err)
	}
}

// seedAudit gives the org an audit chain, as an org that has been used has.
func seedAudit(t *testing.T, h host, org string) {
	t.Helper()
	db, err := store.OpenSQLite(context.Background(), h.db, store.SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := audit.Record(storetest.SystemCtx(t), db, audit.Entry{OrgID: org, ActorType: audit.ActorUser, ActorID: "usr_x", AuthMethod: "password",
		IP: "192.0.2.10", Action: "session.login", Result: audit.Success}); err != nil {
		t.Fatal(err)
	}
}

// replacedAt runs the replacement on h and checks what holds whatever the state of the CA was: every old key is
// compromised and wiped, exactly four new keys are active and sealed, the signer certificates still read, the
// status shows the new pin, and a marker names each of the roots that were in the database.
func replacedAt(t *testing.T, h host, wantRoots int) {
	t.Helper()
	ctx := context.Background()
	res, err := controller.ReplaceCompromisedRoot(ctx, compromiseOpts(h, filepath.Join(t.TempDir(), "tokens")))
	if err != nil {
		t.Fatal(err)
	}
	status, sealed := caRows(t, h)
	if len(status) != 2 || status[cakey.StatusActive] != 4 || status[cakey.StatusCompromised] == 0 || sealed != 4 {
		t.Fatalf("CA keys by status %v, %d sealed", status, sealed)
	}
	db, err := store.OpenSQLite(ctx, h.db, store.SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, _, roots, err := castore.SignerCertificates(storetest.SystemCtx(t), db, pki.PurposeAuditCheckpoint); err != nil || len(roots) != wantRoots+1 {
		t.Fatalf("signer certificates: %d roots, %v; want the new root and %d replaced", len(roots), err, wantRoots)
	}
	if st, err := controller.CAStatus(ctx, h.cfg); err != nil || st.GetRootPin() != res.Pin {
		t.Fatalf("status pin %q, %v", st.GetRootPin(), err)
	}
	n := 0
	for _, m := range rootMarkers(t, filepath.Join(filepath.Dir(h.db), "revocations.log")) {
		if m.Kind == revlog.RootCompromised {
			n++
		}
	}
	if n != wantRoots {
		t.Fatalf("%d root_compromised markers, want one per replaced root (%d)", n, wantRoots)
	}
}

// The replacement works in the overlap of a root rotation: the old root and the new one, and the keys under
// both, are all ended, and each root gets its marker.
func TestReplaceCompromisedRoot_DuringTheOverlapOfARotation(t *testing.T) {
	h, _ := initHost(t)
	if _, err := controller.NewRoot(context.Background(), h.cfg, "", noEnv, time.Now); err != nil {
		t.Fatal(err)
	}
	replacedAt(t, h, 2)
}

// It works with the root offline and a new root that waits for the offline root's signatures: the waiting keys,
// which have no certificate to show for the intermediate, are ended too, and nothing that reads the CA's
// keys fails on them.
func TestReplaceCompromisedRoot_WithAnOfflineRootAndAWaitingRequest(t *testing.T) {
	ctx := context.Background()
	h, _ := initHost(t)
	if _, err := controller.OfflineRoot(ctx, controller.OfflineRootOptions{ConfigPath: h.cfg, Out: filepath.Join(t.TempDir(), "root.age"), Getenv: noEnv}); err != nil {
		t.Fatal(err)
	}
	if _, err := controller.NewRoot(ctx, h.cfg, filepath.Join(t.TempDir(), "r2.csr"), noEnv, time.Now); err != nil {
		t.Fatal(err)
	}
	if status, _ := caRows(t, h); status[cakey.StatusNext] != 2 {
		t.Fatalf("the premise: %v", status)
	}
	replacedAt(t, h, 2)
}

// A root that an earlier rotation retired is compromised with the rest, and marked.
func TestReplaceCompromisedRoot_AfterARotationAndDrop(t *testing.T) {
	ctx := context.Background()
	h, _ := initHost(t)
	now := time.Now()
	if _, err := controller.NewRoot(ctx, h.cfg, "", noEnv, func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	if _, err := controller.DropRoot(ctx, h.cfg, false, false, func() time.Time { return now.Add(38 * rotationDay) }); err != nil {
		t.Fatal(err)
	}
	if status, _ := caRows(t, h); status[cakey.StatusRetired] == 0 {
		t.Fatalf("the premise: %v", status)
	}
	replacedAt(t, h, 2)
}

// A local revocations.log that cannot be read or verified is not guessed around: the markers of the part that
// verifies still refuse an older archive; with none in that part the restore stops with an error that says what to
// do, changes nothing, and goes ahead only when the operator moves the log aside on purpose.
func TestReplaceCompromisedRoot_RestoreWithABrokenLocalLog(t *testing.T) {
	ctx := context.Background()
	h, _ := initHost(t)
	before := backupOf(t, h)
	if _, err := controller.ReplaceCompromisedRoot(ctx, compromiseOpts(h, filepath.Join(t.TempDir(), "tokens"))); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(filepath.Dir(h.db), "revocations.log")
	good, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	state := compromiseState(t, h)
	// Broken after the markers: they are read from the verified part.
	if err := os.WriteFile(logPath, append(slices.Clone(good), []byte("{\"seq\": 99, not json\n")...), 0o640); err != nil { //nolint:gosec // G703: a path of the test
		t.Fatal(err)
	}
	if _, err := controller.Restore(ctx, controller.RestoreOptions{ConfigPath: h.cfg, Archive: before}); !errors.Is(err, controller.ErrOlderThanRootChange) {
		t.Fatalf("a restore with a log broken after the marker = %v", err)
	}
	// Broken before any marker: nothing to read.
	if err := os.WriteFile(logPath, []byte("not a revocation log\n"), 0o640); err != nil { //nolint:gosec // G703: a path of the test
		t.Fatal(err)
	}
	_, err = controller.Restore(ctx, controller.RestoreOptions{ConfigPath: h.cfg, Archive: before})
	if !errors.Is(err, controller.ErrLocalLogBroken) || !strings.Contains(err.Error(), "move it aside") || strings.Count(err.Error(), "line 1") != 1 {
		t.Fatalf("a restore with an unreadable local log = %v", err)
	}
	if got := compromiseState(t, h); got != state {
		t.Fatal("the refused restore changed the state")
	}
	// The operator's explicit choice.
	if err := os.Rename(logPath, logPath+".aside"); err != nil {
		t.Fatal(err)
	}
	if _, err := controller.Restore(ctx, controller.RestoreOptions{ConfigPath: h.cfg, Archive: before}); err != nil {
		t.Fatalf("a restore with the log moved aside: %v", err)
	}
}

// A chain that does not verify before the replacement is not anchored by it: the replacement goes on, the entry of
// the chain says so, the result warns, and only the chains that verify get a checkpoint of the new key.
func TestReplaceCompromisedRoot_DoesNotAnchorABrokenChain(t *testing.T) {
	ctx := context.Background()
	h, _ := initHost(t)
	f := seedFleet(t, h)
	seedAudit(t, h, f.org)
	db, err := store.OpenSQLite(ctx, h.db, store.SQLiteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	sys := storetest.SystemCtx(t)
	if r, err := db.Writer.ExecContext(ctx, "UPDATE audit_log SET action = 'session.logout' WHERE org_id = $1", f.org); err != nil {
		t.Fatal(err)
	} else if n, _ := r.RowsAffected(); n != 1 {
		t.Fatalf("%d entries altered", n)
	}
	res, err := controller.ReplaceCompromisedRoot(ctx, compromiseOpts(h, filepath.Join(t.TempDir(), "tokens")))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], f.org) || !strings.Contains(res.Warnings[0], "did not verify") {
		t.Fatalf("warnings %q", res.Warnings)
	}
	for _, e := range db.Client().AuditEntry.Query().Where(auditentry.Action(audit.ActionRootCompromised)).AllX(sys) {
		broken := e.OrgID != nil && *e.OrgID == f.org
		if strings.Contains(e.Reason, "DID NOT VERIFY") != broken {
			t.Errorf("the entry of chain %v says %q", e.OrgID, e.Reason)
		}
	}
	for _, rc := range db.Client().RootCompromise.Query().AllX(sys) {
		org := ""
		if rc.Chain != audit.InstanceChain {
			org = rc.Chain
		}
		var cps []audit.Checkpoint
		if err := store.ReadTx(sys, db, func(tx *ent.Tx, _ store.Revision) error {
			var err error
			cps, err = audit.CheckpointsAfter(sys, tx, org, rc.Seq-1, 10)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if got, want := len(cps), map[bool]int{true: 0, false: 1}[rc.Chain == f.org]; got != want {
			t.Errorf("chain %s: %d checkpoints at its entry, want %d", rc.Chain, got, want)
		}
	}
}
