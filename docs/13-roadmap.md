# 13 — Roadmap

> Status: Phase 0 is complete and Phase 1 released as v0.1.0; Phase 2 is being built; Phase 3 is
> design. Tags: [F] fact · [R] recommendation · [T] target · [V] verify at implementation
> ([README](README.md#how-to-read-these-documents)).

## Approach

rpmgr is built in four phases. Each phase ends with explicit **exit criteria**; the next phase starts
only when they are met or a recorded decision waives one.

```mermaid
flowchart LR
  P0[Phase 0<br/>Spikes<br/>settle the risky assumptions] --> P1[Phase 1<br/>MVP<br/>one tunnel, done right]
  P1 --> P2[Phase 2<br/>Production<br/>everything a team needs in production]
  P2 --> R1((v1.0.0))
  R1 --> P3[Phase 3<br/>Advanced<br/>P2P, virtual networks, functions, shell, cache, WAF]
```

rpmgr has a single maintainer (D27). There are no dates: each phase ends when its exit criteria are
met, not on a deadline.

**Versioning:** releases are `v<major>.<minor>.<patch>` (SemVer, [RELEASING](../RELEASING.md)).
Phases 1 and 2 ship `v0.x` releases; **v1.0.0** is cut at the end of Phase 2, after the documented
security self-review; an external review is sought but is not a gate (D28). From v1.0.0 on, the
public API (`rpmgr.v1`) and the agent protocol (`rpmgr-tunnel/1`) follow the compatibility rules in
[07](07-api.md#versioning-and-compatibility) and [10](10-operations.md#upgrades-and-version-skew).

## Phase 0 — spikes

**Status: complete (2026-10-07).** S1–S8 have written results in [spikes](spikes/), their code is
archived as `spike/s1` … `spike/s8` (and `spike/s8-arm64`), no ADR is *Proposed*, and the decisions
taken along the way are D35–D47 in [14](14-open-decisions.md). S9 ran at the start of Phase 2
([S9](spikes/S9.md), 2026-10-19), and S10, the socket hand-off study of P2-M17, on 2026-10-25
([S10](spikes/S10.md)). S11, the study of the WAF and the cache library, runs at the start of the first
Phase 3 slice of either feature ([D171](14-open-decisions.md#engineering)); it has not run.

Small, throw-away prototypes that answer the questions the design depends on. The maintainer runs
every spike. Each spike produces a short written result (`docs/spikes/Sx.md`, from
[`docs/spikes/TEMPLATE.md`](spikes/TEMPLATE.md)) and updates the ADR it decides, from *Proposed* to
*Accepted* or to a changed decision. The **Rule** column was agreed before the spikes run (closed
decisions in [14](14-open-decisions.md)): a spike result applies its rule and leaves nothing to
decide.

How spikes run, also agreed before they start:

- **Workflow** ([CONTRIBUTING](../CONTRIBUTING.md#spikes), D36): one issue per spike; the code on
  a `tmp/` branch that is never merged and is kept as the archive tag `spike/sx`; the result, the
  ADR and the affected documents in one PR.
- **Versions** (D39): a spike pins the current releases of what it tests and re-checks, at those
  versions, every `[F]` fact its decision rests on; a re-checked fact cites the new version inline.
- **External parts** (D37): S1 needed the reference testbed, and S6 Let's Encrypt staging and a
  real test zone. Neither gates Phase 0 any more: D45 made the default transport a setting (S1),
  and D46 decided S6 on the local run, with the external run kept as VB-19.
- **Platforms and clients** (D38): S8 runs arm64, armv7 and riscv64 under QEMU user-mode emulation
  when no such hardware is at hand, and arm64 and armv7 again natively on GitHub's hosted arm64
  runners, which replaced the Raspberry Pi 5 (D46). In S3, "real clients" are headless Chromium and Firefox, whose TLS stacks are those of
  Chrome and Firefox, plus curl and Go's `crypto/tls`.

| ID | Question | Method | Pass criteria | Decides | Rule |
|---|---|---|---|---|---|
| **S1** | Is QUIC (quic-go) or TLS + reverse HTTP/2 the better default transport, and by how much? | Benchmark subset from [12](12-testing-and-quality.md#benchmarks): RTT {1, 80} ms × loss {0, 1} %, 1 and 32 streams, CPU per Gbit/s, on the reference testbed (D30, [12](12-testing-and-quality.md#benchmarks)) | Data sufficient to set the default transport policy; numbers recorded | [ADR-0004](adr/0004-quic-default-transport-policy.md), D19; result: D45 | ~~QUIC and TCP + h2 are compared head-to-head on four metrics: single-stream throughput, 32-stream goodput at 1 % loss, connection-setup latency p99 and CPU per Gbit/s ([03](03-connections.md#targets-t)); the default is the transport that wins more of the four; a tie keeps QUIC~~ **Replaced by D45** (2026-10-07): both transports first-class; the default is the setting `default_transport` (shipped `auto`), overridable per connector and per route |
| **S2** | Does reverse HTTP/2 (connector as h2 server on a connection it dialled) give full-duplex streams with half-close and reset semantics? | Prototype with `x/net/http2`: 1 GiB in both directions concurrently; half-close each side; abort mid-stream; gateway-opened session control stream and `OpenRequest`-driven streams for connector-initiated opens; tuned windows and stream limits set on a `ClientConn` over an existing connection; behaviour at the stream limit; stall detection under connection-window pressure; how much of the extra round trip a first chunk carried in `OpenRequest` hides | Correct bytes, FIN and RST mapping in all cases; no deadlock under flow-control pressure; never blocks at the stream limit | [ADR-0005](adr/0005-reverse-http2-fallback.md); result: D40 | Pass: reverse HTTP/2 as designed. Fail: a patched yamux |
| **S3** | Can the gateway multiplex TCP/443 and UDP/443 as designed? | ClientHello peek with real clients (headless Chromium and Firefox, curl, Go; D38) incl. post-quantum key shares; SNI-based certificate selection with `GetConfigForClient`; one quic-go listener serving `h3` and `rpmgr-tunnel/1` | All clients routed correctly; peek within limits; both ALPNs served from one UDP socket | [03](03-connections.md#port-443-multiplexing), [ADR-0004](adr/0004-quic-default-transport-policy.md) | If one quic-go listener cannot serve both ALPNs well, tunnels move to a separate UDP port (gateway boot-file key `listen.tunnel_udp`, [10](10-operations.md#boot-files)) |
| **S4** | Does ConnectRPC carry the agent control session? | Bidirectional stream over `net/http` HTTP/2 with mutual TLS: cancellation, deadlines, message-size limits, HTTP/2 PING liveness, 10 000 concurrent idle sessions (memory); behaviour behind a TLS-passthrough route | All behaviours correct; memory per idle session recorded | [ADR-0010](adr/0010-connectrpc.md), D20; result: [ADR-0016](adr/0016-connectrpc-public-api-grpc-go-agents.md) | ConnectRPC if every check passes; otherwise grpc-go for the agent protocol only |
| **S5** | Do Ent + Atlas deliver the data model on both dialects with tenancy enforced in one place? | Subset schema (orgs, connectors, routes, targets) with composite foreign keys, an `OrgScope` privacy rule, migrations generated and linted for SQLite and PostgreSQL; check which Atlas features the Apache-2.0 community build provides | Cross-org access impossible through the store; migrations apply cleanly on both | [ADR-0011](adr/0011-sqlite-postgres-ent-atlas.md), [ADR-0012](adr/0012-org-scoped-tenancy.md), D18 | Ent + Atlas, using only Apache-2.0 parts (Ent, the `ariga.io/atlas` Go library). If Atlas CLI features we need are missing from the community build, migrations are generated through Ent's Go API. If Ent itself fails (privacy rules, composite foreign keys): bun |
| **S6** | Can certmagic run on the controller with database storage while gateways answer the challenges? | Pebble (local ACME test server), then Let's Encrypt staging: HTTP-01 and TLS-ALPN-01 answered by a gateway; DNS-01 through rpmgr's libdns adapter over the Cloudflare client (fake Cloudflare API with Pebble, then a real test zone with staging), with a second certmagic configuration for HTTP-01/TLS-ALPN-01 on the same storage, chosen per name; locking with two controllers | Certificates issued and renewed for both kinds of names, including a wildcard; no duplicate orders under concurrency | [04](04-security.md#controller-certificates), [08](08-software-stack.md#networking), [15](15-dns.md#acme-dns-01), [ADR-0015](adr/0015-dns-provider-integration.md), D17 | certmagic on the controller. If gateway-answered challenges cannot work with certmagic: acmez (certmagic's ACME library) with rpmgr's own solvers and storage |
| **S7** | Does the PKI behave as designed? | Issue and renew 7-day leaf certificates with new keys; URI and DNS name constraints enforced by Go's verifier; per-identity DNS SANs with `ServerName` set per peer; `VerifyConnection` runs on resumed TLS sessions and rejects a revoked identity; `Reauth` endpoint accepting certificates expired within the grace period and nothing older, and refusing superseded serials; CSR bound to the TLS session via exported keying material | All checks pass; revocation effective on resumed sessions | [ADR-0008](adr/0008-internal-ca-mtls-spiffe.md) | Name constraints not enforced: rely on the `VerifyConnection` checks only. `VerifyConnection` not run on resumed sessions: TLS resumption disabled for internal sessions. CSR binding works: mandatory for `Enroll`, `Renew` and `Reauth`; otherwise not used |
| **S8** | Does pure-Go SQLite cover the controller's platforms? | Current `modernc.org/sqlite` on linux/amd64, arm64, armv7, riscv64 (QEMU user-mode emulation where no hardware is at hand, D38; arm64 and armv7 also natively on GitHub's arm64 runners, D46): test suite, WAL, `VACUUM INTO` | Tests pass on the supported platforms; unsupported ones documented | [ADR-0011](adr/0011-sqlite-postgres-ent-atlas.md) | The controller ships only on platforms that pass; the others are documented as unsupported |
| **S9** | How do controller replicas share session ownership? (Run at the **start of Phase 2**.) | PostgreSQL `LISTEN/NOTIFY` (or polling-free alternative) for the session registry and push fan-out; controller-to-controller mutual TLS for imperative operations; revocation-log shipping to the shared sink with conditional-create sequencing; kill a replica under load | An agent's push reaches it within 1 s of commit; failover within the reconnect backoff | [10](10-operations.md#high-availability), [ADR-0011](adr/0011-sqlite-postgres-ent-atlas.md); result: passed, `LISTEN/NOTIFY` ([S9](spikes/S9.md)) | If `LISTEN/NOTIFY` is insufficient: push fan-out over controller-to-controller mutual TLS. Sub-rules ([D112](14-open-decisions.md#project-and-process)): notifications lost while a replica reconnects cause a full resync, and the revision check of [03](03-connections.md#timeouts-keepalive-and-backoff) stays as the safety net; PgBouncer in transaction mode is unsupported; if MinIO fails conditional create, the S3-compatible sink waits and the filesystem sink stays the requirement for several replicas |
| **S10** | Can a gateway, an all-in-one and a connector hand their listening sockets and sessions to a re-executed binary under systemd without refusing a visitor connection (VB-08)? (Slice 17.2 of P2-M17.) | Model gateway with the hand-off of [ADR-0022](adr/0022-socket-hand-off-by-re-exec.md) on systemd 249 and 257, 500 new visitor connections per second, QUIC and TCP connectors, `udp` flows, failure paths, the all-in-one's database | Rules S-1 to S-7 of [ADR-0022](adr/0022-socket-hand-off-by-re-exec.md#verification) | [03](03-connections.md#restarts-with-socket-hand-off-phase-2), [ADR-0022](adr/0022-socket-hand-off-by-re-exec.md); result: TCP by re-exec passed, the fallbacks of S-2, S-3 and S-4 apply ([S10](spikes/S10.md)) | Each rule's named fallback in ADR-0022 ([D150](14-open-decisions.md#engineering)) |
| **S11** | Can a gateway run Coraza with the OWASP Core Rule Set at a cost a small gateway bears and with false positives an operator can tune away, and should the response cache use a library or a store of our own? (Run at the start of the first Phase 3 slice of the cache or the WAF.) | The small gateway of D30 (2 vCPU, 2 GiB) with the pinned Coraza and CRS: latency, throughput, CPU and memory at paranoia levels 1 to 4 with and without a body; at least 8 real self-hosted applications driven in detection mode; the CRS regression tests; the build with `CGO_ENABLED=0`; and the cache candidates and our own store against the HTTP cache test suite and the hit-path, index and crash tests | Rules W-1 to W-6 and C-1 to C-3 of [ADR-0023](adr/0023-coraza-waf-and-gateway-cache.md#verification) | [17](17-cache-and-waf.md), [03](03-connections.md#cache-and-waf-limits-phase-3), [08](08-software-stack.md#networking), [ADR-0023](adr/0023-coraza-waf-and-gateway-cache.md) | Each rule's named fallback in ADR-0023 ([D173](14-open-decisions.md#engineering)) |

**Exit criteria:** S1–S8 have written results (S1 decided by D45, S6 by D46); every affected ADR
is *Accepted* or changed; the documents in this folder are updated to match.

## Phase 1 — MVP

"One tunnel, done right": the smallest product that is secure, correct under change, and useful for
a homelab or a small team.

**Scope** (everything tagged P1 in [05](05-features.md#feature-catalogue)):

- **Linux only** (D29): every role on amd64 and arm64; connectors on armv7 and riscv64 best effort
  ([05](05-features.md#platform-support)).
- `rpmgr controller`, `gateway`, `connector`, `all-in-one` (controller, gateway and connector in
  one process, [ADR-0019](adr/0019-all-in-one-runs-a-connector.md)); SQLite.
- Enrollment with CA pin; internal CA; 7-day certificates with renewal; deny-list.
- Control session with reconciliation, revisions, apply status, last-known-good.
- Data sessions: QUIC and TLS + reverse HTTP/2, happy eyeballs; multiple gateways per group
  (the WSS transport for TLS-intercepting proxies follows in Phase 2).
- Routes: `http` (ACME HTTP-01/TLS-ALPN-01 and uploaded certificates), `tcp`, `udp`, `tcp_udp`,
  `tls_passthrough`; port pools; TCP/UDP/443 multiplexing; maintenance mode for `http` routes;
  built-in pages for unrouted names and the gateway's own errors.
- Targets: address and unix socket; HTTP, h2c and HTTPS upstreams (verified, pinned key or, by the
  user's choice, unverified); PROXY protocol; targets on several connectors ranked by priority and
  weight, with fallback ([D90](14-open-decisions.md#engineering)).
- Access policies: IP rules and basic auth. Domain verification; trusted domains (D13). Port
  quotas per org and gateway group.
- Connector-local policy.
- Web UI: overview, routes, connectors, gateways, domains and certificates, members, audit log,
  settings (including PKI), YAML view. English only (D32).
- Local accounts, TOTP, roles, sessions, step-up; personal API tokens for the CLI. Invitations and
  password resets as one-time links; e-mail only if SMTP is configured; administrators recover
  another user's access ([D95](14-open-decisions.md#security-defaults)).
- Audit log with hash chain and signed checkpoints stored locally; Prometheus metrics; traffic
  rollups.
- Signed releases; install scripts and binaries served by the controller; backup and restore.

**How it is built.** Twelve GitHub milestones, `P1-M01` … `P1-M12`, in dependency order:

1. walking skeleton and CI;
2. foundations (secrets, store, settings, audit chain, PKI);
3. the agent control plane;
4. the data plane, up to TCP routes end to end;
5. the other route types and the HTTP engine;
6. ACME;
7. the public API and authentication;
8. the resource API and the command line;
9. audit and observability;
10. the web UI;
11. operations and release;
12. the exit criteria.

Each milestone holds one issue per PR-sized slice. A feature stays inert until it is complete
([D52](14-open-decisions.md#project-and-process)). The decisions taken for Phase 1 are D48–D97 in
[14](14-open-decisions.md).

**Exit criteria:**

- End-to-end topology matrix ([12](12-testing-and-quality.md#end-to-end-topology-matrix)) green for
  all P1 route types on QUIC and on TCP/h2, including **zero resets on unchanged routes**.
- Every [T] target in [03](03-connections.md#targets-t) measured, on GitHub-hosted runners until
  the reference testbed runs ([D49](14-open-decisions.md#project-and-process)); each miss has a
  recorded decision.
- Every security regression test in [12](12-testing-and-quality.md#security-testing) that applies
  to P1 scope passes, checked by CI clause by clause.
- Lint bans (`InsecureSkipVerify`, `.Reveal()` outside allowed packages) active in CI.
- Threat model reviewed against the implementation, recorded in `docs/reviews/`.
- An upgrade from one P1 release to the next tested with live traffic, as an automated end-to-end
  test ([D61](14-open-decisions.md#project-and-process)).

**Status (2026-10-23): Phase 1 is complete.** The milestones `P1-M01` … `P1-M12` are closed, and
so are the features and fixes decided since, D78 to D97. v0.1.0, released on 2026-10-19, is its
release. Every exit criterion is met:

| Criterion | State |
|---|---|
| End-to-end matrix | The per-PR cells pass on every PR; the full cross-product and the chaos test run nightly (12.1). The first nightly run found two faults of its cells and a race in the controller, fixed in #397; the nightly runs of 2026-10-12 and 13 passed both, and that of 14 failed only on the flaky test `TestReporter`, fixed in #545 |
| [T] targets | Measured on GitHub-hosted runners on 2026-10-11 and 12 ([ADR-0004](adr/0004-quic-default-transport-policy.md#phase-1-measurements)): setup latency, snapshot apply and resets met; the single-stream and the 32-stream targets missed, with decisions D69 and D70 |
| Security regression tests | Every test of 12 in P1 scope is implemented and marked `done` in `.github/scripts/security-tests.txt`, which CI checks |
| Lint bans | Active in CI: golangci's rules and `tools/bannedapi` |
| Threat model reviewed | [P1-threat-model](reviews/P1-threat-model.md); its medium gaps G1 and G2 are fixed, G3 to G6 resolved by the product owner's decisions (D66 to D68) and a fix; G7, the review of the API's authenticator, done in #428 |
| Upgrade with live traffic | `TestUpgrade` (12.7) passed from the release v0.1.0 to the release candidate `v0.2.0-rc.1` on 2026-10-23 ([D100](14-open-decisions.md#project-and-process), #171): 471 new connections during the upgrade, none failed; fixture data of v0.1.0 (users, TOTP, tokens, policies, settings, a revoked connector, both audit chains) read back intact (#869) |

Before v0.1.0 (#170, [RELEASING](../RELEASING.md#release-process)), the maintainer made the
interim signing keys offline ([D48](14-open-decisions.md#security-defaults)), whose roots every
build carries since #429. VB-19 runs after v0.1.0, all of it before the first release with DNS-01
([D98](14-open-decisions.md#project-and-process)).

## Phase 2 — production

Everything a team needs to run rpmgr in production.

**Scope** (P2 in [05](05-features.md#feature-catalogue)):

- Health checks and passive health for a route's targets, which Phase 1 already ranks by priority
  and weight across connectors ([D90](14-open-decisions.md#engineering)).
- OIDC forward-auth on routes; bandwidth, connection and rate limits; require-header rule.
- Private services (TCP, UDP) with visitor grants and end-to-end TLS.
- `tcp` routes in `http_connect` mode; header-based HTTP matching; ACME DNS-01; custom error pages;
  per-route HTTP timeouts ([D94](14-open-decisions.md#engineering)).
- Live logs; webhooks; audit export and external audit sinks.
- Staged, signed over-the-air updates with rollback, for Linux script installs; update channels
  (`stable`, `prerelease`).
- Socket hand-off: gateways, all-in-ones and Linux connectors restart, for an upgrade too, without
  refusing a visitor connection ([D127](14-open-decisions.md#project-and-process),
  [D147](14-open-decisions.md#engineering)).
- Optional connector-only build (D21).
- Windows service and macOS launchd connectors, installed from the release download; no OTA for
  them before Phase 3 (D29, D99).
- PostgreSQL and multiple controller replicas (S9 first); `rpmgr migrate-db` from SQLite to
  PostgreSQL; KEK from HashiCorp Vault or OpenBao Transit.
- Importers ([11](11-migration.md)); declarative manifests.
- DNS automation with Cloudflare: providers, managed zones, route records, DNS names, adopt and
  release, plan approval, proxied `http` routes ([15](15-dns.md)).
- Service accounts and their tokens; OIDC SSO for the UI; WebAuthn; multi-org UI with shared
  gateway groups and grants (D14); delegated base-domain labels and Instance-Admin approval of
  nested claims (D23).

**How it is built.** Seventeen GitHub milestones, `P2-M01` … `P2-M17`, in the order of
[D101](14-open-decisions.md#project-and-process); P2-M17, added later, is built with v0.3.0, after
P2-M03 to P2-M05 ([D127](14-open-decisions.md#project-and-process)):

1. start: the plan's decisions, the compatibility guarantees of v1.0.0, S9, the agent-version
   window, the capability gate ([D113](14-open-decisions.md#engineering)), the transport studies,
   fuzz targets and follow-ups of Phase 1;
2. over-the-air updates, rollouts and the connector-only build, signed with the release keys of
   the key ceremony ([D126](14-open-decisions.md#security-defaults));
3. route rules on the gateway: header matching, timeouts, require-header, limits, custom error
   pages;
4. target health, CONNECT routes and the WSS transport;
5. live logs, events, alerts, webhooks, audit export and audit sinks;
6. DNS automation with Cloudflare;
7. ACME DNS-01, nested claims, proxied routes and VB-19;
8. PostgreSQL, `rpmgr migrate-db` and key custody: the KEK from Transit, the offline root, root
   rotation;
9. several controller replicas;
10. single sign-on, passkeys, service accounts and OIDC on routes;
11. several orgs, shared gateway groups, org deletion and delegated labels;
12. private services with end-to-end TLS;
13. declarative manifests, and editing and importing YAML;
14. importers;
15. Windows and macOS connectors;
16. the exit criteria;
17. socket hand-off: gateways, all-in-ones and Linux connectors restart without refusing a visitor
    connection.

Each finished group of milestones is a minor release ([D100](14-open-decisions.md#project-and-process)),
with a release milestone that holds its release issue:

| Release | Milestones | Note |
|---|---|---|
| v0.2.0 | P2-M01, P2-M02 | Installed by hand; its release candidate runs `TestUpgrade` from v0.1.0 |
| v0.3.0 | P2-M03 to P2-M05, P2-M17, #968 | The first release delivered over the air; the first whose gateway hosts may hand their `ufw` to rpmgr for the port pools ([D152](14-open-decisions.md#engineering)); the first whose gateways and all-in-ones hand their sockets over on a restart ([D127](14-open-decisions.md#project-and-process)) |
| v0.4.0 | P2-M06, P2-M07 | The first release with DNS-01; all of VB-19 runs before it ([D98](14-open-decisions.md#project-and-process)) |
| v0.5.0 | P2-M08, P2-M09 | |
| v0.6.0 | P2-M10, P2-M11 | |
| v0.7.0 | P2-M12 to P2-M15 | The last 0.y release, whose agents a 1.0 controller accepts ([D115](14-open-decisions.md#engineering)) |
| v1.0.0 | P2-M16 | After the self-review |

Each finished milestone is a pre-release to test: `vX.Y.0-beta.N` while other milestones of its
release are open, `rc.1` after the last, which starts the release's freeze
([D128](14-open-decisions.md#project-and-process),
[RELEASING](../RELEASING.md#milestone-pre-releases)).

The rules of Phase 1 hold:

- One issue per PR-sized slice, titled `<milestone>.<n> <PR title>`; a slice split into stacked
  PRs keeps its issue, and its PRs carry `Refs`, the last one `Closes`.
- Each area milestone opens with a design slice. It writes the area's design into these documents
  first, records the area's decisions in [14](14-open-decisions.md) (an accepted item of the plan
  that changes a recorded rule gets the next D number), and registers the area's security
  regression tests as `p2` ([12](12-testing-and-quality.md#security-testing)).
- A feature stays inert until it is complete
  ([D52](14-open-decisions.md#project-and-process)); the slice that makes it reachable writes its
  CHANGELOG entry and its pages of the user guide
  ([D91](14-open-decisions.md#project-and-process)).
- D64's lighter checks hold until slice 16.13 switches on those of v1.0.0
  ([D116](14-open-decisions.md#project-and-process)).

The decisions taken for Phase 2 start at D100 in [14](14-open-decisions.md).

**Exit criteria:**

- Every feature marked P2 in [05](05-features.md#feature-catalogue) implemented and tested.
- Importers tested against real source configurations and databases (SQLite, MySQL, PostgreSQL)
  ([11](11-migration.md)).
- HA failover tested: killing a controller replica drops no tunnelled connection.
- Cross-tenant leak suite green with two orgs.
- DNS automation tested against the fake Cloudflare API in CI and against a real test zone: no
  foreign record is ever modified, and VB-09–VB-12 have recorded results.
- Documented self-review completed: threat model checked against the code, review of every
  security-sensitive package, a fuzzing campaign. An external security review is sought (paid or
  sponsored) but is not a gate (D28); its findings, if any, are addressed, and the v1.0.0 release
  notes state whether it happened → **v1.0.0**.

How each criterion is shown:

| Criterion | Shown by | Milestones |
|---|---|---|
| Every P2 feature implemented and tested | Each P2 row of 05 is a set of slices; every `p2` test of `.github/scripts/security-tests.txt` is `done`, which CI checks; the full end-to-end matrix runs nightly | P2-M02 to P2-M17 |
| Importers against real sources | Fixtures in CI; the maintainer's real configurations and databases, on SQLite, MySQL and PostgreSQL, run locally and the results recorded | P2-M14, P2-M16 |
| HA failover drops no tunnelled connection | S9; a test in the nightly end-to-end run that kills a replica | P2-M01, P2-M09 |
| Cross-tenant leak suite | Each new API service brings its fixtures; a sweep over every kind of principal before v1.0.0 | every milestone, P2-M16 |
| DNS automation | The fake Cloudflare API in CI; the run sheets of [D110](14-open-decisions.md#project-and-process) for VB-09 to VB-12 (the probe and its sheet: [test/cfprobe](../test/cfprobe/README.md)), and again on the 1.0 release candidate | P2-M06, P2-M07, P2-M16 |
| Self-review | The threat model checked against the code; review records that together cover every security-sensitive package; the fuzzing campaign of [D117](14-open-decisions.md#project-and-process); an external review sought early ([D109](14-open-decisions.md#project-and-process)) | P2-M16 |

Besides the criteria: VB-19 before v0.4.0 ([D98](14-open-decisions.md#project-and-process));
VB-20 before v1.0.0 ([D118](14-open-decisions.md#project-and-process)); and Phase 1's upgrade
criterion with v0.2.0 ([D100](14-open-decisions.md#project-and-process)). Some of these need the
maintainer's own resources: a Cloudflare account and zone, a public host, real importer sources and
the reference testbed.

## Phase 3 — advanced

Each item is independent and can be scheduled on its own. Each item gets its detailed design in
these documents before it is implemented ([CONTRIBUTING](../CONTRIBUTING.md#documenting-features));
a Phase 3 sketch is a plan, not an open question.

| Item | Depends on | Notes |
|---|---|---|
| P2P upgrade for private services | Private services (P2) | Relay stays the fallback |
| Virtual networks (WireGuard) | Local policy `allow_vnet_routes` | Linux first; keys generated on agents |
| Edge functions (`workerd`) | Signed release manifest distributes the runtime | `allow_functions` |
| Remote shell | Shell grants, step-up, WebSocket ticket | Off by default; see [14](14-open-decisions.md) |
| SSH ad-hoc tunnels | User SSH keys | `ssh -R` to a gateway, authenticated by users' registered SSH keys |
| Egress proxy and static file targets | `allow_egress_proxy`, path allow-list | |
| HTTP/3 ingress | S3 | Shares UDP/443 |
| Terraform provider | Stable `rpmgr.v1` | |
| ~~Socket hand-off on gateway restart~~ | — | Moved to Phase 2, P2-M17 ([D127](14-open-decisions.md#project-and-process)) |
| More DNS providers; per-gateway public addresses with health-aware DNS records; DNS for gateway tunnel and WSS hostnames; Authenticated Origin Pulls | DNS automation (P2) | [15](15-dns.md), D22, D25 |
| OTLP audit sink | Audit sinks (P2) | Moved from Phase 2 ([D141](14-open-decisions.md#engineering)); syslog over TLS, webhook and object storage cover Phase 2 |
| Active connections view | — | |
| OTA for Windows and macOS connectors | Windows and macOS connectors (P2) | Needs a root-equivalent updater per platform (D29) |
| Helm chart | OCI images | [00](00-vision-and-scope.md#non-goals) |
| Gateway response cache | Terminated http routes (P1), control-session operations (P2) | Opt-in per route; strict RFC 9111 shared cache, cache rules, purge, a Cache tab; designed in [17](17-cache-and-waf.md) ([D171](14-open-decisions.md#engineering), [D172](14-open-decisions.md#engineering)); the library choice is decided by [S11](#phase-0--spikes) |
| WAF on gateways | Terminated http routes (P1), the S11 result | Coraza with the OWASP Core Rule Set, detection before blocking, scopes with an enforced floor, a WAF tab; designed in [17](17-cache-and-waf.md) ([D171](14-open-decisions.md#engineering), [D173](14-open-decisions.md#engineering), [ADR-0023](adr/0023-coraza-waf-and-gateway-cache.md)) |
| Cloud KMS providers (AWS, GCP, Azure) for the KEK | KMS interface (P2) | By demand ([04](04-security.md#secrets-at-rest-and-in-logs)) |

## Verification backlog

`[V]` items that do not need a Phase 0 spike. Each is checked when the related feature is
implemented, and the result recorded in the PR.

| ID | Item | Where used |
|---|---|---|
| VB-01 | Choose a maintained WebAuthn library and check its attestation and passkey support | [04](04-security.md#human-authentication-and-sessions) |
| VB-02 | ~~Minimum Go version that provides `http.CrossOriginProtection`~~ **Resolved:** present in Go 1.25 [F Go 1.25.14 `net/http/csrf.go:36`] | [04](04-security.md#human-authentication-and-sessions) |
| VB-03 | ~~systemd `LoadCredentialEncrypted=` and TPM sealing availability on the [supported distributions](10-operations.md#supported-platforms)~~ **Partly resolved** (2026-10-07, distribution package metadata): systemd 252 on Debian 12 (also the base of Raspberry Pi OS, not queried itself), 255 on Ubuntu 24.04, 252 on Rocky and Alma Linux 9, so `LoadCredentialEncrypted=` is available; Ubuntu 22.04 has 249, where `rpmgr controller init` uses `file`. Installer side checked (2026-10-09): the role units verify with `systemd-analyze verify` on systemd 257 (Debian 13, with `LoadCredentialEncrypted=`) and 249 (Ubuntu 22.04, KEK file), and `init` chooses the source by version (`check-units.sh`, `TestInit_KEKSourceBySystemdVersion`). Open: TPM sealing, which needs a TPM; it is checked after v1.0.0 | [04](04-security.md#secrets-at-rest-and-in-logs), [10](10-operations.md#install) |
| VB-04 | ~~Go protobuf support for the `debug_redact` field option in text and JSON output~~ **Resolved** (2026-10-08): none in protobuf-go v1.36.12, which reads the option only in its descriptor code; rpmgr redacts `(rpmgr.v1.sensitive)` fields itself | [04](04-security.md#secrets-at-rest-and-in-logs) |
| VB-05 | ~~Tooling for cosign signatures, SLSA provenance and SBOM generation in the release pipeline~~ **Partly resolved** (2026-10-09, workflow `release`): syft 1.54.1 writes the SPDX JSON SBOM from the source tree, with the Go modules of `go.mod` and the npm packages of the web UI's lockfile that are not development dependencies, checked locally; `actions/attest-build-provenance` 4.2.2 records SLSA provenance and cosign (`sigstore/cosign-installer` 4.1.2) signs keylessly with the workflow's identity. Both need GitHub's OIDC token and are checked on the first release tag | [04](04-security.md#release-signing), [ADR-0013](adr/0013-signed-ota.md) |
| VB-06 | ~~connect-query maturity with TanStack Query; fallback: thin hand-written hooks over generated clients~~ **Resolved** (2026-10-09): connect-query 2.3.1 calls the method descriptors that protoc-gen-es 2.16 generates, through TanStack Query 5.104, with typed requests and responses; the UI skeleton's overview uses it and is tested with Connect's router transport. The fallback is not needed | [08](08-software-stack.md#frontend), [ADR-0014](adr/0014-vite-react-spa.md) |
| VB-07 | ~~CodeMirror 6 under the strict CSP (style nonces)~~ **Resolved** (2026-10-09): CodeMirror 6 (`@codemirror/view` 6.43.14) writes its styles into style elements and gives them the nonce set with `EditorView.cspNonce`. The UI reads the page's nonce from its `csp-nonce` meta element. Under the controller's CSP in Chromium (Playwright 1.63), the YAML view's styles apply with no CSP violation; without the nonce, the same browser test fails because they are blocked | [09](09-web-ui.md), [ADR-0014](adr/0014-vite-react-spa.md) |
| ~~VB-08~~ | ~~Listening-socket hand-off across restarts of a gateway and of an all-in-one, between two processes on Linux (TCP straightforward; UDP/QUIC harder)~~ Verified by spike S10 ([S10](spikes/S10.md), 2026-10-25) under the rules of [ADR-0022](adr/0022-socket-hand-off-by-re-exec.md#verification): TCP by re-exec with inherited sockets passed; for UDP and QUIC the fallback applies, the old process reading the sockets until it exits, and so does S-4's, the old process accepting until the new one has sessions of every connector ([D127](14-open-decisions.md#project-and-process), [D150](14-open-decisions.md#engineering)) | [05](05-features.md#operations) |
| VB-09 | Cloudflare rate-limit scope: whether account-owned tokens have their own budget, and how a 429 caused by rpmgr affects the same user's dashboard and other tokens. **Run 2026-11-04** (probe `test/cfprobe`, [#1083](https://github.com/felix-homelab/rpmgr/pull/1083), Free plan): a sequential burst of 1500 reads in 6 min 24 s (about 3.9 requests/s) got no 429, so the documented limit was not reached. The run neither confirms nor contradicts the limit and answers none of the scope questions, which stay open; the budget in 15 stays | [15](15-dns.md#batches-failures-and-the-rate-budget) |
| ~~VB-10~~ | ~~Cloudflare record comments and batches: the marker round-trips unchanged; a batch patch can change the comment alone; which operation a failed batch reports; listing by comment~~ **Resolved** (2026-11-04, probe `test/cfprobe`, two runs, Free plan): the 51-character marker and a 100-character comment round-trip unchanged; a batch patch changes the comment alone (content, TTL and ID stay); a record without a marker is untouched; a failed batch is all-or-nothing and answers HTTP 400 with error 9005, whose text names the failing record by name and type; listing by `comment.exact` is honoured [F VB-10, run 2026-11-04] | [15](15-dns.md#ownership-ledger) |
| VB-11 | Cloudflare proxy: a proxied CNAME to a name in another Cloudflare account (error 1014 or not); proxied wildcards on all plans; request-size and timeout limits that affect routes; whether ACME HTTP-01 reaches the origin through the proxy. **Partly resolved** (2026-11-04, probe `test/cfprobe`, Free plan): a CNAME with `proxied=false` (TTL 120) and with `proxied=true` (TTL 1, automatic) is accepted and listed as sent, and a proxied wildcard CNAME is accepted on the Free plan [F VB-11, run 2026-11-04]. Open: a CNAME at the apex (the zone's apex had records), error 1014 for a proxied CNAME to another account's name (needs a second account, before 7.3), request-size and timeout limits, ACME HTTP-01 through the proxy | [15](15-dns.md#proxied-http-routes) |
| VB-12 | Cloudflare zones and tokens: adding a zone needs no proof of ownership (assumed); partial, secondary and child-zone behaviour; `GET /zones` paging with more than 50 zones; `moved` zones; verifying account-owned tokens; whether a token can be scoped below a zone. **Partly resolved** (2026-11-04, probe `test/cfprobe`, Free plan, one active full zone): a user token verifies at `/user/tokens/verify` and an account-owned token at `/accounts/{id}/tokens/verify`; the zone reports status `active` and type `full`; a token scoped to one zone sees exactly that zone; an under-scoped token gets HTTP 403, code 10000, on reads and writes [F VB-12, run 2026-11-04]. Open: no proof of ownership when adding a zone, partial, secondary and child zones, paging with more than 50 zones, `moved` zones | [15](15-dns.md#connecting-importing-and-disconnecting) |
| VB-13 | ~~Produce minisign-format Ed25519 signatures with the chosen hardware token, for signing-key statements and release manifests; fallback: rpmgr's own documented raw Ed25519 signature format. Due before the first release with OTA; the v0.x releases of Phase 1 use interim file keys (D48). The format part is checked: minisign 0.12's signatures verify in `internal/release`, and the reverse ([04](04-security.md#release-signing)); the hardware token remains~~ **Not needed** (2026-10-23, D126): the release keys stay minisign key files on offline media, and no hardware token signs | [04](04-security.md#release-signing), [ADR-0013](adr/0013-signed-ota.md) |
| VB-14 | ~~The package name `rpmgr` is free in Debian, Fedora, Homebrew, winget and GHCR~~ **Resolved** (2026-10-09, 2026-10-19): Homebrew has no formula and no cask `rpmgr` (formulae.brew.sh API, 404); winget-pkgs has no manifest that names `rpmgr` (GitHub code search); GHCR names are per owner, and the image is `ghcr.io/felix-homelab/rpmgr`. Debian and Fedora, whose package APIs were not reachable from the machine that checked, no longer matter: rpmgr ships no OS packages (D99) | [ADR-0001](adr/0001-name-rpmgr.md) |
| VB-15 | ~~`/install.sh` verification chain (root key → signing-key statement → manifest → SHA-256) with OpenSSL ≥ 3.0 (Ed25519 `pkeyutl -rawin`, BLAKE2b-512 prehash) on the supported distributions~~ **Resolved** (2026-10-09, `test/installsh`, images pinned by digest): the script verifies and installs on Debian 12 (OpenSSL 3.0.22), Debian 13 (3.5.7), Ubuntu 22.04 (3.0.2), Ubuntu 24.04 (3.0.13) and Rocky Linux 9 (3.5.5), and refuses Ubuntu 20.04's OpenSSL 1.1.1f; `internal/installsh` tests refuse every broken link of the chain. Raspberry Pi OS is Debian 12 based and was not run itself; AlmaLinux and RHEL 9 were not run besides Rocky | [04](04-security.md#install-scripts) |
| VB-16 | ~~protovalidate-es maturity as the react-hook-form resolver; fallback: hand-written zod schemas~~ **Resolved** (2026-10-09): protovalidate-es 1.3.0 validates the generated messages in the browser with the server's rules, CEL and RE2 patterns included, as react-hook-form 7.89's resolver. Its CEL and RE2 engines are interpreters in TypeScript, without `eval`, `new Function` or WebAssembly, so it runs under the strict CSP. The fallback is not needed | [09](09-web-ui.md), [08](08-software-stack.md#frontend) |
| VB-17 | ~~An IANA Private Enterprise Number registered for rpmgr before Phase 1, for the OID of the CSR-binding extension; S7 used 32473, the number reserved for documentation (RFC 5612)~~ **Resolved:** the binding travels in the PKCS #9 `challengePassword` attribute, which needs no registration (D62, superseding D47's OID under 2.25, which Go cannot parse) | [04](04-security.md#flow), [S7](spikes/S7.md) |
| VB-18 | ~~A session whose stream writers have been blocked for more than 200 ms is deprioritised for new streams: check that the signal works on QUIC and on reverse HTTP/2 under load, with the benchmark harness (formerly part of S1)~~ **Resolved** (2026-10-12, [ADR-0004](adr/0004-quic-default-transport-policy.md#phase-1-measurements)): with a blocked session, its connector got 11 to 13 % of new connections on QUIC and 23 % on reverse HTTP/2, from 50 % before, on both runners | [03](03-connections.md#multiple-gateways), [ADR-0004](adr/0004-quic-default-transport-policy.md), [ADR-0005](adr/0005-reverse-http2-fallback.md) |
| ~~VB-19~~ | ~~ACME against Let's Encrypt staging and a real Cloudflare zone: HTTP-01 and TLS-ALPN-01 answered by real gateways from the internet (multi-perspective validation), DNS-01 through the real Cloudflare API with propagation, the marker comment and TXT removal; run sheet in `spikes/s6/README.md` on the tag `spike/s6` (D46). D46 placed it before the first release that issues ACME certificates, and D50 split off the HTTP-01/TLS-ALPN-01 part for v0.1.0. By D98, v0.1.0 is released without it, and all of VB-19 runs in one session before the first release with DNS-01 (Phase 2): the HTTP-01/TLS-ALPN-01 part with the product itself, on a public host the maintainer provides, by the run sheet [`test/vb19/README.md`](../test/vb19/README.md), whose `rehearse.sh` runs it locally against Pebble and the fakes; the same sheet carries the DNS-01 part, with the product and the maintainer's real Cloudflare zone (slice 7.4), in place of the run sheet of S6~~ **Resolved** (2026-11-20, run sheet [`test/vb19/README.md`](../test/vb19/README.md), v0.4.0-rc.1 on Debian 13, public VM): HTTP-01 passed with TCP 443 closed and TLS-ALPN-01 with TCP 80 closed, a new ACME account per phase making Let's Encrypt staging validate each time; DNS-01 passed through the real Cloudflare API: a held zone import, a plan approval, challenge TXT creation and removal, the address record published and removed with its route, and the records of others unchanged. `a1 a2 b1 b2 c1 c2` and `d1` to `d11` PASS [F VB-19, run 2026-11-20]. The challenge TXT's marker comment was checked indirectly: the adapter deletes a challenge TXT only when the comment it reads back from Cloudflare equals its marker ([15](15-dns.md#acme-dns-01)), so the removal (`d5`) shows that the comment came back unchanged; raw lines in [`test/vb19/results/2026-11-20.txt`](../test/vb19/results/2026-11-20.txt) | [04](04-security.md#controller-certificates), [05](05-features.md#tls-and-domains), [08](08-software-stack.md#networking), [S6](spikes/S6.md) |
| VB-20 | The benchmark matrix on the reference testbed (D30), before v1.0.0; until then the [T] targets are measured on GitHub-hosted runners and the release regression check is reported only (D49) | [12](12-testing-and-quality.md#benchmarks), [03](03-connections.md#targets-t) |
| VB-21 | The WSS transport through a real corporate TLS-intercepting proxy (Phase 2, slice 4.12): the data session completes, carries traffic, and the proxy sees only the outer TLS; CI runs the same cell with mitmproxy only (`TestWSS_InterceptingProxy`) | [03](03-connections.md#transport-selection), [12](12-testing-and-quality.md#end-to-end-topology-matrix), [12](12-testing-and-quality.md#security-testing) |
| VB-22 | ~~`buf breaking` in its FILE mode accepts `Open` on a new field number of `ControllerMessage` while 3 stays reserved, and refuses a reuse of 3 (Phase 2, slice 5.2)~~ **Resolved** (2026-10-25, slice 5.2): with buf v1.73.0 a new field `open_operation = 9` passes; dropping the reserved name `open` fails ("Previously present reserved name"), and so does reusing 3 ("reserved range [3] is missing values") [F buf v1.73.0 `buf breaking --against .git#ref=origin/main`, run 2026-10-25]; so the name `open` stays reserved too | [03](03-connections.md#control-session) |
| VB-23 | The syslog sink against a real syslog server (rsyslog or syslog-ng) over TLS: RFC 5425 octet counting, the server's certificate checked, a reconnect without a gap (Phase 2, slice 5.20) | [04](04-security.md#audit-log) |
| VB-24 | Conditional create (`If-None-Match: *`) and Object Lock in compliance mode on common S3-compatible stores (AWS S3, Cloudflare R2, Backblaze B2) and the SILO container CI uses: a second create refused with 412, a locked object neither overwritten nor deleted (Phase 2, slices 5.15, 5.16, 9.1) | [04](04-security.md#audit-log), [04](04-security.md#revocation-log) |
| VB-25 | The firewall helper's units against a real `ufw` on Debian 13, Ubuntu 22.04 and 24.04 (Phase 2, slice 2 of D152): the sandbox of `rpmgr-firewall.service` (writable paths, `CapabilityBoundingSet=`, `RestrictAddressFamilies=`, the creation of `/run/ufw.lock`), the output of `ufw status numbered`, and the start and trigger limits under a flood of writes of the desired file (`TriggerLimitIntervalSec=` on systemd 249) | [10](10-operations.md#host-firewall-helper-phase-2), [04](04-security.md#host-firewall-for-port-pools-phase-2) |
| VB-26 | The format of Cloudflare identifiers (zone, account, record, token): 32 lower-case hex characters in every response of a real account, which the client's check relies on (Phase 2, slice 6.2) | [15](15-dns.md#cloudflare-specifics) |
| VB-27 | A `PATCH` in the batch endpoint with `"comment": ""` removes the comment of a record, which releasing a record relies on to take rpmgr's marker off (Phase 2, slice 6.15) | [15](15-dns.md#ownership-ledger) |
| VB-28 | The Transit calls of the controller's own client against both HashiCorp Vault and OpenBao, a current release of each: `encrypt`, `decrypt` and `rewrap` with a base64 `context` on a `derived` `aes256-gcm96` key, the key read at start (`type`, `derived`, `latest_version`), the `vault:v<n>:` ciphertext prefix, AppRole login and `renew-self`, the 403 and 429 answers, and that a changed context fails `decrypt` (Phase 2, slices 8.8 and 8.9) | [04](04-security.md#kek-in-vault-or-openbao-transit) |
| VB-29 | The facts of S9 re-checked on the oldest and the newest supported PostgreSQL major (15 and 19 on 2026-11-24, [D174](14-open-decisions.md#engineering)): the `LISTEN/NOTIFY` limit and commit ordering of `async.c`, notifications lost across a reconnect, advisory lock behaviour on a lost connection, and `clock_timestamp()` in a lease statement; and the whole database suite on both (Phase 2, slice 8.2) | [10](10-operations.md#high-availability), [06](06-data-model.md#connecting-to-postgresql-phase-2) |
| VB-30 | The copier's value mapping on real data of both dialects: times written by the store on SQLite keep their value at the microsecond precision of PostgreSQL, and every column type of the Ent schema survives a round trip with an equal content hash (Phase 2, slice 8.3) | [06](06-data-model.md#copying-a-database) |
| VB-31 | Transit parity between Vault and OpenBao, a current release of each, beyond VB-28's calls: the `errors` text of a `decrypt` with a wrong context or a malformed ciphertext (the client treats a 400 that says `message authentication failed` or names the ciphertext as a value that does not open), the exact `errors` text for a version below the minimum decryption version (`ciphertext or signature version is disallowed by policy (too old)` is the expected one), for a version that is too new (`invalid ciphertext: version is too new`) and for an undecodable ciphertext (`invalid ciphertext: …`), `auth/token/lookup-self` answering 200 for a valid token and 403 for one that is gone, a `404` for a wrong mount and a `400` for a missing key, `lease_duration` and `renewable` of `renew-self` for a root, a service and a batch token, `Retry-After` on a 429, and the answer when the key's minimum decryption version excludes the ciphertext (Phase 2, slice 8.8) | [04](04-security.md#kek-in-vault-or-openbao-transit) |
| VB-32 | The listing of object versions (`GET ?versions`) of the revocation-log sink on AWS S3, MinIO or SILO and one more S3-compatible store: that a key's versions and delete markers come together, the newest first, with `IsLatest` on the first and a non-increasing `LastModified`, across pages whose markers (`NextKeyMarker`, `NextVersionIdMarker`) end inside a key; that a plain PUT to a locked key and a plain DELETE keep the locked original readable by its version ID; that credentials without `s3:ListBucketVersions` or `s3:GetObjectVersion` get 403 `AccessDenied` (the restore names the permission on any 403); and that a version ID of `null` of a bucket whose versioning started late can be read (Phase 2, slice 9.2) | [04](04-security.md#revocation-log) |

## Risks

| Risk | Impact | Mitigation |
|---|---|---|
| quic-go throughput or CPU cost below targets (NewReno, no GRO, ~1 core per session) | Slower than a direct connection on bulk transfers | The transport is a setting: instance default, per connector and per route (D45); TCP/h2 is first-class; several sessions per connector |
| quic-go API changes (pre-1.0) | Churn in the tunnel layer | Wrapped behind `internal/tunnel`; pinned versions; upgrade with the e2e matrix |
| ConnectRPC unsuitable for the agent stream | Rework of the control session | **Happened** (S4): grpc-go carries the agent protocol with the same protobuf contract ([ADR-0016](adr/0016-connectrpc-public-api-grpc-go-agents.md)) |
| Ent/Atlas complexity or limits | Slower data-layer work | S5; bun fallback; the schema is plain SQL underneath |
| Scope: Phase 3 items (WireGuard mesh, `workerd`) are each large | Delays v1.0 | Phase 3 starts only after v1.0.0; each item is independent |
| Release-signing key custody | Compromised or lost update keys | One maintainer holds two root keys and the signing key as encrypted files on offline media, one root off-site, read only by an offline live system; either root can sign alone; signing-key rotation without new binaries ([04](04-security.md#release-signing), D10, D126) |
| Single maintainer (bus factor 1) | Development and releases stop if the maintainer is unavailable | Design documents, ADRs and runbooks written down; two root keys on media in two places; Apache-2.0, so others can fork and continue |
| Users of other tunnel tools expect wire compatibility | Adoption friction | Importer and parallel-run cutover plan ([11](11-migration.md)) |
| A DNS-job bug deletes or rewrites production DNS records | Outage of the published names, possibly of mail or other services | Owned records only; ledger plus marker; deletion guard and held zones; fail-static; property tests and the fake Cloudflare API in CI ([15](15-dns.md)) |
| A DNS-provider token leaks | Takeover of every name in the token's zones | Write-only, KEK-encrypted storage; zone-scoped, IP-restricted, expiring tokens; managed zones separate from mail zones ([04](04-security.md#threat-model)) |
| The WAF costs more CPU or memory than a small gateway bears, or its false positives cost operators more than it protects | Gateways slow or users blocked; an operator turns the WAF off | Off by default, detection before blocking, one-click exclusions, paranoia level per scope; S11's rules W-1 to W-4 with fallbacks before any code ([ADR-0023](adr/0023-coraza-waf-and-gateway-cache.md)) |
| A cache stores a response meant for one visitor and serves it to another | A leak between visitors | Never a response to credentials or with `Set-Cookie`, `private` or `no-store`; the route in the key; the access policy before the cache; named tests ([17](17-cache-and-waf.md), [12](12-testing-and-quality.md#security-testing)) |
| Cloudflare API changes or rate limits | DNS automation fails or slows down | Own small client behind the `Provider` interface; fail-static; budget well below the limit; VB-09–VB-12 |
