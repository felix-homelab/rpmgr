// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/felix-homelab/rpmgr/internal/config"
)

// TestDocumentedBootFiles parses the example boot files of docs/10-operations.md, so the documents
// and the code cannot drift apart.
func TestDocumentedBootFiles(t *testing.T) {
	doc, err := os.ReadFile("../../docs/10-operations.md")
	if err != nil {
		t.Fatal(err)
	}
	blocks := regexp.MustCompile("(?s)```yaml\n(# /etc/rpmgr/(\\w[\\w-]*)\\.yaml\n.*?)```").FindAllStringSubmatch(string(doc), -1)
	seen := map[string]bool{}
	for _, b := range blocks {
		role, body := b[2], b[1]
		var f config.File
		switch role {
		case "controller":
			f = &config.Controller{}
		case "gateway":
			f = &config.Gateway{}
		case "connector":
			f = &config.Connector{}
		default:
			continue
		}
		if err := config.Parse([]byte(body), f); err != nil {
			t.Errorf("the documented %s.yaml: %v", role, err)
		}
		seen[role] = true
	}
	if len(seen) != 3 {
		t.Fatalf("found documented boot files for %v, want controller, gateway and connector", seen)
	}
}

func TestDefaults(t *testing.T) {
	var c config.Controller
	if err := config.Parse([]byte("version: 1\npublic_url: https://panel.example.com\n"), &c); err != nil {
		t.Fatal(err)
	}
	if c.Listen.HTTPS != ":443" || *c.Listen.HTTP != ":80" || c.Listen.Admin != "127.0.0.1:7381" ||
		c.Database.Driver != "sqlite" || c.Database.DSN != "/var/lib/rpmgr/controller.db" ||
		c.KEK.Source != config.KEKSystemdCredential || c.KEK.Name != "rpmgr-kek" {
		t.Errorf("controller defaults: %+v", c)
	}
	if err := config.Parse([]byte("version: 1\npublic_url: https://p.example\nlisten: {http: \"\"}\n"), &c); err != nil || *c.Listen.HTTP != "" {
		t.Errorf("an empty listen.http must disable port 80, not take the default: %q, %v", *c.Listen.HTTP, err)
	}
	var g config.Gateway
	if err := config.Parse([]byte("version: 1\ncontroller: {endpoints: [https://p.example]}\n"), &g); err != nil {
		t.Fatal(err)
	}
	if g.IdentityDir != "/var/lib/rpmgr/identity" || g.StateDir != "/var/lib/rpmgr" || g.Listen.TCP != ":443" ||
		g.Listen.UDP != ":443" || g.Listen.TunnelUDP != "" || *g.Listen.HTTP != ":80" || g.Listen.Admin != "127.0.0.1:7382" {
		t.Errorf("gateway defaults: %+v", g)
	}
	var n config.Connector
	if err := config.Parse([]byte("version: 1\ncontroller: {endpoints: [https://p.example]}\n"), &n); err != nil {
		t.Fatal(err)
	}
	if n.PolicyFile != "/etc/rpmgr/policy.yaml" || n.Listen.Admin != "127.0.0.1:7383" || n.StateDir != "/var/lib/rpmgr" {
		t.Errorf("connector defaults: %+v", n)
	}
}

// pt is an agent boot file with controller.passthrough.
func pt(address, hostnames string) string {
	y := "version: 1\ncontroller:\n  endpoints: [https://panel.example.com]\n  passthrough:\n"
	if address != "" {
		y += "    address: \"" + address + "\"\n"
	}
	if hostnames != "" {
		y += "    hostnames: " + hostnames + "\n"
	}
	return y
}

// TestPassthrough: a gateway may forward to a private controller; the address alone forwards the
// agent names, with hostnames the UI too.
func TestPassthrough(t *testing.T) {
	for _, y := range []string{pt("10.0.0.5:443", ""), pt("ctl.internal:8443", "[panel.example.com, xn--bcher-kva.example]"),
		pt("[2001:db8::5]:443", "[panel.example.com]")} {
		var g config.Gateway
		if err := config.Parse([]byte(y), &g); err != nil {
			t.Errorf("%q: %v", y, err)
		}
	}
	var g config.Gateway
	if err := config.Parse([]byte("version: 1\ncontroller: {endpoints: [https://p.example]}\n"), &g); err != nil ||
		g.Controller.Passthrough.Address != "" || len(g.Controller.Passthrough.Hostnames) != 0 {
		t.Errorf("no passthrough by default: %+v %v", g.Controller.Passthrough, err)
	}
	var a config.AllInOne
	if err := config.Parse([]byte("version: 1\npublic_url: https://p.example\ncontroller: {passthrough: {address: \"10.0.0.5:443\"}}\n"), &a); err == nil ||
		!strings.Contains(err.Error(), "controller") {
		t.Errorf("all-in-one with a passthrough: %v, want the unknown key refused", err)
	}
}

// TestPostgresController: a controller's boot file takes driver postgres with a password file or a
// credential, and its state directory is then /var/lib/rpmgr; all-in-one still refuses it.
func TestPostgresController(t *testing.T) {
	const ctl = "version: 1\npublic_url: https://panel.example.com\n"
	var c config.Controller
	if err := config.Parse([]byte(ctl+"database: {driver: postgres, dsn: postgres://rpmgr@db.example.com/rpmgr, password_file: /etc/rpmgr/db-password}\n"), &c); err != nil {
		t.Fatal(err)
	}
	if c.Database.Driver != "postgres" || c.Database.PasswordFile != "/etc/rpmgr/db-password" || c.State() != config.PostgresStateDir {
		t.Errorf("controller on PostgreSQL: %+v, state %q", c.Database, c.State())
	}
	var s config.Controller
	if err := config.Parse([]byte(ctl), &s); err != nil || s.Database.Driver != "sqlite" || s.State() != "/var/lib/rpmgr" {
		t.Errorf("default database: %+v %v", s.Database, err)
	}
	var a config.AllInOne
	err := config.Parse([]byte(ctl+"database: {driver: postgres, dsn: postgres://rpmgr@db.example.com/rpmgr}\n"), &a)
	if err == nil || !strings.Contains(err.Error(), "all-in-one") {
		t.Errorf("all-in-one on PostgreSQL: %v, want it refused", err)
	}
}

// TestRefused: each case changes a valid file in one place and must be refused with a message that
// names the problem.
func TestRefused(t *testing.T) {
	const ctl = "version: 1\npublic_url: https://panel.example.com\n"
	const agent = "version: 1\ncontroller: {endpoints: [https://panel.example.com]}\n"
	const s3 = "{endpoint: \"https://s3.example.com\", region: r, credentials_file: /c}"
	cases := []struct {
		name, role, yaml, want string
	}{
		{"empty file", "controller", "", "empty"},
		{"unknown top-level key", "controller", ctl + "listen_https: \":443\"\n", "listen_https"},
		{"unknown nested key", "controller", ctl + "kek: {source: file, path: /k, mode: \"0600\"}\n", "mode"},
		{"misspelt key in an inline section", "gateway", agent + "identitydir: /x\n", "identitydir"},
		{"second document", "controller", ctl + "---\n" + ctl, "more than one"},
		{"wrong type", "controller", "version: one\npublic_url: https://p.example\n", "cannot unmarshal"},
		{"no version", "controller", "public_url: https://p.example\n", "version"},
		{"version 2", "controller", "version: 2\npublic_url: https://p.example\n", "version"},
		{"no public_url", "controller", "version: 1\n", "public_url"},
		{"http public_url", "controller", "version: 1\npublic_url: http://p.example\n", "public_url"},
		{"public_url with a path", "controller", "version: 1\npublic_url: https://p.example/ui\n", "public_url"},
		{"public_url with a user", "controller", "version: 1\npublic_url: https://u@p.example\n", "public_url"},
		{"public_url with a query", "controller", "version: 1\npublic_url: https://p.example?x\n", "public_url"},
		{"public_url without a host", "controller", "version: 1\npublic_url: https:///\n", "public_url"},
		{"postgres without a DSN", "controller", ctl + "database: {driver: postgres}\n", "database.dsn"},
		{"postgres with two password sources", "controller", ctl + "database: {driver: postgres, dsn: postgres://u@h/d, password_file: /a, password_credential: b}\n", "not both"},
		{"relative password file", "controller", ctl + "database: {driver: postgres, dsn: postgres://u@h/d, password_file: pw}\n", "absolute"},
		{"sqlite with a password file", "controller", ctl + "database: {driver: sqlite, password_file: /a}\n", "no password"},
		{"postgres key that does not exist", "controller", ctl + "database: {driver: postgres, dsn: postgres://u@h/d, password: x}\n", "password"},
		{"unknown driver", "controller", ctl + "database: {driver: mysql}\n", "driver"},
		{"relative database path", "controller", ctl + "database: {dsn: controller.db}\n", "dsn"},
		{"database path with a pragma", "controller", ctl + "database: {dsn: \"/x.db?_pragma=foreign_keys(0)\"}\n", "dsn"},
		{"KEK from the environment", "controller", ctl + "kek: {source: env}\n", "environment"},
		{"KMS without a section", "controller", ctl + "kek: {source: kms}\n", "kms section"},
		{"KMS section on a file KEK", "controller", ctl + "kek: {source: file, path: /k, kms: {address: \"https://v.example:8200\", key: k, token_file: /t}}\n", "kek.kms is for"},
		{"KMS with a path", "controller", ctl + "kek: {source: kms, path: /k, kms: {address: \"https://v.example:8200\", key: k, token_file: /t}}\n", "no name and no path"},
		{"KMS over http", "controller", ctl + "kek: {source: kms, kms: {address: \"http://v.example:8200\", key: k, token_file: /t}}\n", "kek.kms.address"},
		{"KMS address with a path", "controller", ctl + "kek: {source: kms, kms: {address: \"https://v.example:8200/v1\", key: k, token_file: /t}}\n", "kek.kms.address"},
		{"KMS without a key", "controller", ctl + "kek: {source: kms, kms: {address: \"https://v.example:8200\", token_file: /t}}\n", "kek.kms.key"},
		{"KMS without a login", "controller", ctl + "kek: {source: kms, kms: {address: \"https://v.example:8200\", key: k}}\n", "token_file and approle"},
		{"KMS with both logins", "controller", ctl + "kek: {source: kms, kms: {address: \"https://v.example:8200\", key: k, token_file: /t, approle: {role_id_file: /r, secret_id_file: /s}}}\n", "exclusive"},
		{"KMS with a relative token file", "controller", ctl + "kek: {source: kms, kms: {address: \"https://v.example:8200\", key: k, token_file: t}}\n", "kek.kms.token_file"},
		{"KMS AppRole without a secret ID file", "controller", ctl + "kek: {source: kms, kms: {address: \"https://v.example:8200\", key: k, approle: {role_id_file: /r}}}\n", "secret_id_file"},
		{"KMS with a relative CA file", "controller", ctl + "kek: {source: kms, kms: {address: \"https://v.example:8200\", key: k, token_file: /t, ca_file: ca.pem}}\n", "kek.kms.ca_file"},
		{"KMS with a token in the boot file", "controller", ctl + "kek: {source: kms, kms: {address: \"https://v.example:8200\", key: k, token: abc}}\n", "token"},
		{"KEK file without a path", "controller", ctl + "kek: {source: file}\n", "absolute path"},
		{"KEK file with a relative path", "controller", ctl + "kek: {source: file, path: kek}\n", "absolute path"},
		{"KEK credential with a path", "controller", ctl + "kek: {source: systemd-credential, path: /k}\n", "credential name"},
		{"KEK credential name with a slash", "controller", ctl + "kek: {source: systemd-credential, name: a/b}\n", "credential name"},
		{"certificate without a key", "controller", ctl + "tls: {cert_file: /etc/rpmgr/ui.crt}\n", "go together"},
		{"key without a certificate", "controller", ctl + "tls: {key_file: /etc/rpmgr/ui.key}\n", "go together"},
		{"relative certificate path", "controller", ctl + "tls: {cert_file: ui.crt, key_file: /k}\n", "tls.cert_file"},
		{"port missing", "controller", ctl + "listen: {https: \"443\"}\n", "listen.https"},
		{"port 0", "controller", ctl + "listen: {admin: \"127.0.0.1:0\"}\n", "listen.admin"},
		{"port too large", "controller", ctl + "listen: {https: \":65536\"}\n", "listen.https"},
		{"port with a sign", "controller", ctl + "listen: {https: \":+443\"}\n", "listen.https"},
		{"listener without a port", "controller", ctl + "listen: {https: \"0.0.0.0\"}\n", "listen.https"},
		{"unknown log level", "controller", ctl + "log: {level: verbose}\n", "log"},
		{"unknown log format", "connector", agent + "log: {format: xml}\n", "log"},
		{"tracing endpoint not a URL", "controller", ctl + "tracing: {otlp_endpoint: \"collector:4318\"}\n", "tracing.otlp_endpoint"},
		{"tracing sample ratio above 1", "gateway", agent + "tracing: {otlp_endpoint: \"https://c.example/v1/traces\", sample_ratio: 1.5}\n",
			"tracing.sample_ratio"},
		{"unknown tracing key", "connector", agent + "tracing: {endpoint: \"https://c.example\"}\n", "endpoint"},
		{"no endpoints", "gateway", "version: 1\n", "endpoints"},
		{"http endpoint", "connector", "version: 1\ncontroller: {endpoints: [http://p.example]}\n", "endpoints[0]"},
		{"relative identity dir", "gateway", agent + "identity_dir: identity\n", "identity_dir"},
		{"bad tunnel port", "gateway", agent + "listen: {tunnel_udp: \":x\"}\n", "listen.tunnel_udp"},
		{"relative policy file", "connector", agent + "policy_file: policy.yaml\n", "policy_file"},
		{"admin on all interfaces", "controller", ctl + "listen: {admin: \"0.0.0.0:7381\"}\n", "listen.admin"},
		{"admin on a public address", "gateway", agent + "listen: {admin: \"203.0.113.5:7382\"}\n", "listen.admin"},
		{"admin on a host name", "connector", agent + "listen: {admin: \"admin.example:7383\"}\n", "listen.admin"},
		{"passthrough without a host", "gateway", pt(":443", ""), "controller.passthrough.address"},
		{"passthrough without a port", "gateway", pt("10.0.0.5", ""), "controller.passthrough.address"},
		{"passthrough port 0", "gateway", pt("10.0.0.5:0", ""), "controller.passthrough.address"},
		{"passthrough port 65536", "gateway", pt("ctl.internal:65536", ""), "controller.passthrough.address"},
		{"passthrough hostnames without an address", "gateway", pt("", "[panel.example.com]"), "need controller.passthrough.address"},
		{"passthrough hostname in upper case", "gateway", pt("10.0.0.5:443", "[Panel.example.com]"), "hostnames[0]"},
		{"passthrough hostname of one label", "gateway", pt("10.0.0.5:443", "[panel]"), "hostnames[0]"},
		{"passthrough hostname with a port", "gateway", pt("10.0.0.5:443", "[ok.example.com, \"p.example.com:443\"]"), "hostnames[1]"},
		{"passthrough hostname as an IP address", "gateway", pt("10.0.0.5:443", "[192.0.2.1]"), "hostnames[0]"},
		{"passthrough wildcard hostname", "gateway", pt("10.0.0.5:443", "[\"*.example.com\"]"), "hostnames[0]"},
		{"hand-off drain above 24 h", "gateway", agent + "handoff: {drain: 25h}\n", "handoff.drain"},
		{"negative hand-off drain", "connector", agent + "handoff: {drain: -1s}\n", "handoff.drain"},
		{"hand-off drain is no duration", "gateway", agent + "handoff: {drain: soon}\n", "cannot unmarshal"},
		{"unknown hand-off key", "gateway", agent + "handoff: {wait: 1m}\n", "wait"},
		{"passthrough on a connector", "connector", pt("10.0.0.5:443", ""), "only a gateway"},
		{"a relative sink directory", "controller", ctl + "revocation_log: {sink: mnt/sink}\n", "absolute"},
		{"an s3 section with a directory sink", "controller", ctl + "revocation_log: {sink: /mnt/sink, s3: " + s3 + "}\n", "s3:// sink only"},
		{"an s3 section without a sink", "controller", ctl + "revocation_log: {s3: " + s3 + "}\n", "goes with an s3:// sink"},
		{"an s3 sink without a bucket", "controller", ctl + "revocation_log: {sink: \"s3:///p\", s3: " + s3 + "}\n", "bucket"},
		{"an s3 sink with a query", "controller", ctl + "revocation_log: {sink: \"s3://b/p?x=1\", s3: " + s3 + "}\n", "nothing else"},
		{"an s3 sink with an empty path part", "controller", ctl + "revocation_log: {sink: \"s3://b/p//q\", s3: " + s3 + "}\n", "nothing else"},
		{"an s3 sink without the store", "controller", ctl + "revocation_log: {sink: \"s3://b/p\"}\n", "endpoint"},
		{"an s3 endpoint that is no URL", "controller", ctl + "revocation_log: {sink: \"s3://b/p\", s3: {endpoint: store, region: r, credentials_file: /c}}\n", "endpoint"},
		{"an s3 sink without a region", "controller", ctl + "revocation_log: {sink: \"s3://b/p\", s3: {endpoint: \"https://s3.example.com\", credentials_file: /c}}\n", "region"},
		{"an s3 sink with a relative credentials file", "controller", ctl + "revocation_log: {sink: \"s3://b/p\", s3: {endpoint: \"https://s3.example.com\", region: r, credentials_file: c}}\n", "credentials_file"},
		{"an s3 sink without a prefix", "controller", ctl + "revocation_log: {sink: \"s3://b\", s3: " + s3 + "}\n", "prefix"},
		{"an s3 sink with a slash for a prefix", "controller", ctl + "revocation_log: {sink: \"s3://b/\", s3: " + s3 + "}\n", "prefix"},
		{"an s3 prefix with a dot segment", "controller", ctl + "revocation_log: {sink: \"s3://b/a/./c\", s3: " + s3 + "}\n", "segment"},
		{"an s3 prefix with a dot-dot segment", "controller", ctl + "revocation_log: {sink: \"s3://b/a/../c\", s3: " + s3 + "}\n", "segment"},
		{"an s3 prefix with a control character", "controller", ctl + "revocation_log: {sink: \"s3://b/a\\u0001b\", s3: " + s3 + "}\n", "nothing else"},
		{"an s3 lock below the minimum", "controller", ctl + "revocation_log: {sink: \"s3://b/p\", s3: {endpoint: \"https://s3.example.com\", region: r, credentials_file: /c, lock_days: 7}}\n", "lock_days"},
		{"an s3 lock above the maximum", "controller", ctl + "revocation_log: {sink: \"s3://b/p\", s3: {endpoint: \"https://s3.example.com\", region: r, credentials_file: /c, lock_days: 4000}}\n", "lock_days"},
		{"an http endpoint on a public host", "controller", ctl + "revocation_log: {sink: \"s3://b/p\", s3: {endpoint: \"http://s3.example.com\", region: r, credentials_file: /c}}\n", "loopback"},
		{"an unknown s3 key", "controller", ctl + "revocation_log: {sink: \"s3://b/p\", s3: {endpoint: \"https://s3.example.com\", region: r, credentials_file: /c, secret: x}}\n", "secret"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := map[string]config.File{"controller": &config.Controller{}, "gateway": &config.Gateway{}, "connector": &config.Connector{}}[tc.role]
			err := config.Parse([]byte(tc.yaml), f)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error about %q", err, tc.want)
			}
		})
	}
}

func TestLoadAndPath(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "controller.yaml")
	if err := os.WriteFile(p, []byte("version: 1\npublic_url: https://p.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var c config.Controller
	if err := config.Load(p, &c); err != nil || c.PublicURL != "https://p.example" {
		t.Fatalf("Load: %+v, %v", c, err)
	}
	if err := config.Load(filepath.Join(dir, "missing.yaml"), &c); !os.IsNotExist(err) {
		t.Errorf("missing file: %v", err)
	}
	big := filepath.Join(dir, "big.yaml")
	if err := os.WriteFile(big, []byte("version: 1\n#"+strings.Repeat("x", 70<<10)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := config.Load(big, &c); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Errorf("a 70 KiB file: %v", err)
	}
	if err := config.Load(p, &config.Gateway{}); err == nil {
		t.Error("a controller file loaded as gateway file")
	}
	env := map[string]string{"RPMGR_CONFIG": "/srv/c.yaml"}
	getenv := func(k string) string { return env[k] }
	if got := config.Path("/x.yaml", "gateway", getenv); got != "/x.yaml" {
		t.Errorf("flag: %s", got)
	}
	if got := config.Path("", "gateway", getenv); got != "/srv/c.yaml" {
		t.Errorf("RPMGR_CONFIG: %s", got)
	}
	if got := config.Path("", "gateway", func(string) string { return "" }); got != "/etc/rpmgr/gateway.yaml" {
		t.Errorf("default: %s", got)
	}
}

// TestAdminPrivateAddress: the admin listener may be bound to a private interface, for scrapers and
// load-balancer checks.
func TestAdminPrivateAddress(t *testing.T) {
	for _, addr := range []string{"10.0.0.5:7381", "[fd00::5]:7381", "localhost:7381"} {
		var c config.Controller
		if err := config.Parse([]byte("version: 1\npublic_url: https://panel.example.com\nlisten: {admin: \""+addr+"\"}\n"), &c); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
}

// TestAllInOne: an all-in-one file takes the controller's and the gateway's defaults, and splits
// into a controller whose ports 443 and 80 are the gateway's, and a gateway and a connector whose
// identities and state live under state_dir (ADR-0019).
func TestAllInOne(t *testing.T) {
	var a config.AllInOne
	if err := config.Parse([]byte("version: 1\npublic_url: https://panel.example.com\n"), &a); err != nil {
		t.Fatal(err)
	}
	c, g := a.Controller(), a.Gateway()
	if c.PublicURL != "https://panel.example.com" || c.Listen.HTTPS != ":443" || *c.Listen.HTTP != "" || c.Listen.Admin != "127.0.0.1:7381" ||
		c.Database.DSN != "/var/lib/rpmgr/controller.db" || c.KEK.Source != config.KEKSystemdCredential || c.KEK.Name != "rpmgr-kek" {
		t.Errorf("controller part: %+v", c)
	}
	if len(g.Controller.Endpoints) != 1 || g.Controller.Endpoints[0] != "https://panel.example.com" || g.Listen.TCP != ":443" ||
		g.Listen.UDP != ":443" || *g.Listen.HTTP != ":80" || g.IdentityDir != "/var/lib/rpmgr/gateway/identity" || g.StateDir != "/var/lib/rpmgr/gateway" {
		t.Errorf("gateway part: %+v", g)
	}
	n := a.Connector()
	if len(n.Controller.Endpoints) != 1 || n.Controller.Endpoints[0] != "https://panel.example.com" || n.PolicyFile != "/etc/rpmgr/policy.yaml" ||
		n.IdentityDir != "/var/lib/rpmgr/connector/identity" || n.StateDir != "/var/lib/rpmgr/connector" {
		t.Errorf("connector part: %+v", n)
	}
	var own config.AllInOne
	if err := config.Parse([]byte("version: 1\npublic_url: https://p.example\nstate_dir: /srv/rpmgr\npolicy_file: /srv/policy.yaml\n"), &own); err != nil {
		t.Fatal(err)
	}
	if n := own.Connector(); n.PolicyFile != "/srv/policy.yaml" || n.StateDir != "/srv/rpmgr/connector" {
		t.Errorf("connector part with its own paths: %+v", n)
	}
	for _, tc := range []struct{ yaml, want string }{
		{"version: 1\npublic_url: https://p.example\npolicy_file: policy.yaml\n", "policy_file"},
		{"version: 1\npublic_url: https://p.example\nallow_targets: []\n", "allow_targets"},
		{"version: 1\n", "public_url"},
		{"version: 1\npublic_url: https://p.example\nstate_dir: lib\n", "state_dir"},
		{"version: 1\npublic_url: https://p.example\nlisten: {tcp: \"443\"}\n", "listen.tcp"},
		{"version: 1\npublic_url: https://p.example\nlisten: {https: \":443\"}\n", "https"},
		{"version: 1\npublic_url: https://p.example\nidentity_dir: /x\n", "identity_dir"},
		{"version: 1\npublic_url: https://p.example\nkek: {source: env}\n", "environment"},
	} {
		var b config.AllInOne
		if err := config.Parse([]byte(tc.yaml), &b); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: %v, want an error about %q", tc.yaml, err, tc.want)
		}
	}
}

// TestKEKSourceFor: a new boot file takes the systemd credential from systemd 250, else a file.
func TestKEKSourceFor(t *testing.T) {
	for v, want := range map[int]string{0: config.KEKFile, 249: config.KEKFile, 250: config.KEKSystemdCredential, 257: config.KEKSystemdCredential} {
		if got := config.KEKSourceFor(v); got != want {
			t.Errorf("systemd %d: %s, want %s", v, got, want)
		}
	}
}

func TestHandoffDrain(t *testing.T) {
	const agent = "version: 1\ncontroller: {endpoints: [https://panel.example.com]}\n"
	for _, tc := range []struct {
		yaml string
		want time.Duration
	}{
		{agent, config.DefaultHandoffDrain},
		{agent + "handoff: {drain: 90s}\n", 90 * time.Second},
		{agent + "handoff: {drain: 0s}\n", 0},
		{agent + "handoff: {drain: 24h}\n", config.MaxHandoffDrain},
	} {
		var g config.Gateway
		if err := config.Parse([]byte(tc.yaml), &g); err != nil || g.Handoff.DrainPeriod() != tc.want {
			t.Errorf("%q: %v, %v, want %v", tc.yaml, g.Handoff.DrainPeriod(), err, tc.want)
		}
	}
}

// TestFirewall (D152): the firewall section is off by default, takes ufw and a maximum range, and
// refuses anything else; an all-in-one's gateway puts its firewall directory beside the state
// directory, not inside the gateway's own.
func TestFirewall(t *testing.T) {
	const agent = "version: 1\ncontroller: {endpoints: [https://panel.example.com]}\n"
	var g config.Gateway
	if err := config.Parse([]byte(agent), &g); err != nil || g.Firewall.On() || g.Firewall.Dir != "/var/lib/rpmgr/firewall" {
		t.Fatalf("by default: %+v, %v", g.Firewall, err)
	}
	if _, _, ok := g.Firewall.Range(); ok {
		t.Error("a maximum range by default")
	}
	g = config.Gateway{}
	if err := config.Parse([]byte(agent+"state_dir: /srv/rpmgr\nfirewall: {backend: ufw, max_range: 20000-29999}\n"), &g); err != nil {
		t.Fatal(err)
	}
	if from, to, ok := g.Firewall.Range(); !g.Firewall.On() || !ok || from != 20000 || to != 29999 || g.Firewall.Dir != "/srv/rpmgr/firewall" {
		t.Errorf("parsed %+v (%d-%d %v)", g.Firewall, from, to, ok)
	}
	var a config.AllInOne
	if err := config.Parse([]byte("version: 1\npublic_url: https://p.example\nstate_dir: /srv/rpmgr\nfirewall: {backend: ufw}\n"), &a); err != nil {
		t.Fatal(err)
	}
	if gw := a.Gateway(); !gw.Firewall.On() || gw.Firewall.Dir != "/srv/rpmgr/firewall" {
		t.Errorf("all-in-one's gateway: %+v", gw.Firewall)
	}
	for name, y := range map[string]string{
		"another backend":       "firewall: {backend: nftables}\n",
		"a range without ufw":   "firewall: {max_range: 20000-29999}\n",
		"reversed":              "firewall: {backend: ufw, max_range: 30000-20000}\n",
		"port 0":                "firewall: {backend: ufw, max_range: 0-100}\n",
		"above 65535":           "firewall: {backend: ufw, max_range: 20000-65536}\n",
		"no dash":               "firewall: {backend: ufw, max_range: 20000}\n",
		"text":                  "firewall: {backend: ufw, max_range: a-b}\n",
		"an unknown key":        "firewall: {backend: ufw, ports: [22]}\n",
		"a range with a space":  "firewall: {backend: ufw, max_range: \"20000 - 29999\"}\n",
		"a range with a prefix": "firewall: {backend: ufw, max_range: \"-1-100\"}\n",
	} {
		var g config.Gateway
		if err := config.Parse([]byte(agent+y), &g); err == nil {
			t.Errorf("%s: %q was accepted", name, y)
		}
	}
	var c config.Connector
	if err := config.Parse([]byte(agent+"firewall: {backend: ufw}\n"), &c); err == nil {
		t.Error("a connector has no firewall section")
	}
}

// TestRevocationLogS3: an s3:// sink is a bucket and a prefix that ends in a slash unless it is empty;
// a directory is not one.
func TestRevocationLogS3(t *testing.T) {
	for sink, want := range map[string][2]string{
		"s3://bucket/p":        {"bucket", "p/"},
		"s3://bucket/revlog":   {"bucket", "revlog/"},
		"s3://bucket/a/b/":     {"bucket", "a/b/"},
		"s3://my.bucket-1/x/y": {"my.bucket-1", "x/y/"},
	} {
		b, p, ok, err := config.RevocationLog{Sink: sink}.S3Sink()
		if err != nil || !ok || b != want[0] || p != want[1] {
			t.Errorf("%s: %q %q %v %v, want %v", sink, b, p, ok, err, want)
		}
	}
	if _, _, ok, err := (config.RevocationLog{Sink: "/mnt/sink"}).S3Sink(); ok || err != nil {
		t.Errorf("a directory: %v %v", ok, err)
	}
	var c config.Controller
	yml := "version: 1\npublic_url: https://panel.example.com\nrevocation_log:\n  sink: s3://bucket/revlog\n  s3: {endpoint: \"https://s3.example.com\", region: eu-central-1, credentials_file: /etc/rpmgr/s3-credentials, lock_days: 90}\n"
	if err := config.Parse([]byte(yml), &c); err != nil {
		t.Fatal(err)
	}
	if c.RevocationLog.S3.LockDays != 90 || c.RevocationLog.S3.Region != "eu-central-1" || c.RevocationLog.S3.CredentialsFile != "/etc/rpmgr/s3-credentials" {
		t.Errorf("parsed %+v", c.RevocationLog)
	}
}
