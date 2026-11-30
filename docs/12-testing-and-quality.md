# 12 — Testing and quality

> Status: Phase 1 is implemented. Tags: [F] fact · [R] recommendation · [T] target · [V] verify
> at implementation ([README](README.md#how-to-read-these-documents)). Performance targets are
> defined in [03-connections.md](03-connections.md#performance-budget); security controls in
> [04-security.md](04-security.md). This document defines how they are proven.

## Test strategy

**Definition of done** ([CONTRIBUTING](../CONTRIBUTING.md#definition-of-done), applied to every
change): the project builds cleanly with no new warnings, existing tests pass, new or changed
behaviour has tests that cover **error cases and edge conditions** (invalid input, boundary values,
failure paths) and not only the happy path, and anything that could not be run or verified is stated
in the change description.

| Layer | What | Examples | Runs |
|---|---|---|---|
| **Unit** | Pure logic, no network | Snapshot compiler, local-policy evaluation, authorization rules, framing encode/decode, backoff schedule, revision ordering, ClientHello routing decisions | Every commit |
| **Property** | Invariants over generated inputs | Compiler determinism (same database state, identity and capabilities → byte-identical snapshot and hash); unchanged resources keep equal hashes across unrelated edits; "latest wins" revision application never goes backwards without a new `db_epoch` ([03](03-connections.md#revisions-and-ordering)); DNS: the desired record set and plan hash are deterministic, applying a plan and planning again yields an empty plan, and no generated plan touches a foreign record ([15](15-dns.md)) | Every commit |
| **Fuzz** (Go native fuzzing) | Parsers facing untrusted or semi-trusted input | Stream framing (`varint ‖ protobuf`, size limits), `StreamOpen`/`StreamResult` handling, TLS ClientHello parser on the 443 peek path, local-policy parser (parse error ⇒ deny-all), importer inputs ([11](11-migration.md)), enrollment token format/checksum, boot files, release manifests with their signing-key statements, minisign signatures and keys, signed snapshots as agents verify them, the manifest YAML reader. Each parser added later brings its own target in the PR that adds it | Short smoke run per PR; long runs nightly; crashers become regression tests |
| **Store** | Database behaviour on both dialects | Migrations, privacy rules, composite foreign keys, atomic token consumption ([04](04-security.md#tokens)) | Every PR |
| **Integration** (in-process) | Controller + gateway + connector in one test binary, real sockets on loopback | Enrollment → session → route → traffic; reconciliation with `Rejected` (malformed snapshot) and last-known-good; local-policy blocks as resource-level `not_ready` with the snapshot `Applied`; policy reload; asynchronous drain after `Applied`; revocation via `DenyListUpdate`; DNS job against a **fake Cloudflare API** (an in-process HTTP server with pagination, 429 with `retry-after`, all-or-nothing batch failures, comment length limits, A/CNAME coexistence errors, pending and partial zones, injected latency and crashes between call and commit) | Every PR |
| **End-to-end** | Real processes/containers, real network impairment | [End-to-end topology matrix](#end-to-end-topology-matrix) | Subset per PR, full nightly |
| **Frontend** | SPA | Unit tests for form ↔ proto mapping (no field may be dropped on save), apply-status rendering; Playwright e2e against an all-in-one instance: first-user setup, login with MFA, enroll a connector, create a route, see `applied`, see a `rejected` reason, see a local-policy `not_ready` target with its command, revoke; [R] axe accessibility checks on every page | Unit per PR; Playwright per PR on a small set, full nightly |

### Database tests

- **Dual-dialect migrations.** Every migration is applied on SQLite and PostgreSQL, from an empty
  database and from the schema of every supported previous release with fixture data; the resulting
  schema must equal the Ent schema, and fixture data must survive ([06](06-data-model.md)).
  Regenerating the migrations from the Ent schema must yield no new file, a changed `atlas.sum` must
  be refused, and on SQLite a file that leaves a foreign-key violation must be rolled back
  ([06](06-data-model.md#migrations)).
- **PostgreSQL versions** (Phase 2, [D174](14-open-decisions.md#engineering)). The whole database
  suite runs on the oldest and the newest supported PostgreSQL major; a server below the floor is
  refused at start, naming both versions, with a test per boundary: one below the floor, the
  floor, a major above the newest tested.
- **The copier** ([06](06-data-model.md#copying-a-database)). A seeded database, with every table
  filled and a sealed canary in every sealed column, is copied in all four combinations of SQLite
  and PostgreSQL, and the counts and content hashes agree. The error paths: a target with a row;
  a target at another schema version; a source ahead of the binary; a source a controller holds;
  a table missing from the order, which fails the build; a self-referencing table copied in
  passes; a cycle that stops the copy with the table named; an interrupted copy (the process
  killed, the connection cut) that leaves the target empty; a row changed in flight, which fails
  the hash; times at the edge of microsecond precision; and `config_seq`, `db_epoch` and every
  sealed byte identical afterwards.
- **Retiring.** After `migrate-db` the source carries `retired_at` and a controller refuses to start
  on it, also after a restart; `--no-retire` leaves it usable; a copy that failed or whose hash
  differed retires nothing; backup and restore retire nothing.
- **Advisory locks.** Two migrators on one PostgreSQL database run one after the other, and the
  second finds nothing to do; a second controller, and a command that needs the database to
  itself, is refused while one runs; replicas take the lock shared and coexist, and a Transit
  rewrap and `rpmgr migrate` take it shared and a local `kek rotate` exclusively; a lost
  connection stops the controller at once, a controller that has just taken the lock does not write
  for one stop bound, and the lock's connection survives an idle period longer than the server's
  `idle_session_timeout`; a restore into a new database refuses while the old one named by
  `--replaces` has a held lock or a live node; a replica that finds a live row with another boot
  nonce refuses to start; a node that did not stop clean counts as possibly having a backlog.
- **Leases and the database clock.** Two replicas whose clocks differ by 5 s in either direction
  never hold a lease together, and a lease expires at the database's time. A lease that another
  replica takes **between a job's check and its commit** makes the commit fail, under `READ
  COMMITTED`.
- **Envelope v2** ([04](04-security.md#envelope-format-v2)). Version 1 values open and version 2
  values are written. A header cut at every byte, a length that overruns, a wrapped key over its
  bound, a swapped table, column or row (the AAD), another KEK identifier and another wrapper
  kind do not open, and are one error; a Transit outage is another error; page tokens issued
  before a restart verify after it.
- **Transit** ([04](04-security.md#kek-in-vault-or-openbao-transit)), against a fake that follows
  the documented API and, nightly, against Vault and OpenBao containers (VB-28). Wrong context,
  403, 5xx and a timeout (each with its retries), a renewed token, a token file replaced, a login
  that fails, a wrong mount, a key of another type or not derived, and a redirect that is not
  followed; a value sealed under another mount or key is refused before any call; the secret ID
  file read again at each login.
- **Store scoping.** Without a scope, with a forged scope and with `privacy.DecisionContext` set,
  no row is reachable; plain SQL cannot make a row reference another org's row
  ([06](06-data-model.md#tenancy-enforcement)).
- **Cross-tenant leak suite.** Two orgs with identical resources. Generated from the service
  registry: every `Get`, `List`, `Update`, `Delete` and every streaming method is called by a user
  of org B with IDs from org A. Expected: `NotFound` (not `PermissionDenied`, so existence does not
  leak), empty lists, and no row of org A changed. A new RPC is covered automatically. [R] As
  built (`TestCrossTenantLeaks`, against a running controller): the Owner of org B, stepped up,
  calls every method that is not public, its request's ID fields filled with org A's IDs. On org A
  every org method answers `NotFound`; on org B with A's other IDs, and outside orgs, no answer
  holds anything of org A; afterwards every row of org A in every org-owned table is unchanged. An
  ID field the suite has no org A value for fails it, so each new kind of resource brings its
  fixture.
- **S3-compatible storage.** The tests of the S3 client, the revocation-log sink and the audit
  object-storage sink run against the SILO container, the maintained fork of MinIO, whose project
  was archived and whose images were removed; the image is pinned by digest in CI. Other stores
  are checked by VB-24 ([13](13-roadmap.md#verification-backlog)).
- **Authorization-annotation completeness.** A test walks every registered RPC and fails if one
  lacks the `(rpmgr.v1.authz)` option; the server also refuses to start in that case
  ([04](04-security.md#one-enforcement-point-with-defence-in-depth)).

## End-to-end topology matrix

The matrix runs controller, gateways and connectors as separate processes in containers, so that
restarts, kills and network impairment are real.

**Dimensions**

| Dimension | Values |
|---|---|
| Route type | `tcp`, `udp` (payloads below and above the datagram limit, [03](03-connections.md#udp-routes)), `tcp_udp` (both on one port), `http` (h1, h2, WebSocket, gRPC), `http` with ACME (against Pebble, the local ACME test server, as in [S6](spikes/S6.md); Phase 2: DNS-01 through the fake Cloudflare API with a test DNS server answering the challenges), `tls_passthrough`, private TCP, private UDP; Phase 2: `tcp` with `http_connect`, load-balanced routes with health checks |
| Transport | Each value of the transport setting: `auto`, `quic`, `h2`, also mixed per route on one connector ([03](03-connections.md#transport-selection)); QUIC; TLS + reverse HTTP/2 (all streams gateway-opened, connector-initiated streams via `OpenRequest`); WSS through a TLS-intercepting proxy test double, Phase 2 ([03](03-connections.md#transports-and-fallback)) |
| Scenario | Steady state; configuration change on an **unrelated** route; change on the **same** route; route removed (drain); gateway planned restart (`Drain`); gateway `SIGKILL`; controller down; controller restore with a new `db_epoch`; connector revoked; tightened access policy; target blocked by local policy; policy file edited and reloaded (no new revision); certificate expiry and grace re-authentication (fake clock); clock skew; UDP blackholed mid-session; NAT rebinding (source port change) |

**Assertions** (every cell):

- Data integrity: echo services verify checksums in both directions.
- **0 connection resets on unchanged routes** during configuration changes
  ([03](03-connections.md#configuration-reconciliation)).
- Half-close: after the client's FIN the service still delivers its remaining bytes
  ([03](03-connections.md#one-stream-per-user-connection)).
- `apply_status` reaches the expected state (`applied`, or `rejected` with the expected reason).
- Recovery times stay within the bounds implied by [03](03-connections.md#timeouts-keepalive-and-backoff)
  (e.g. when UDP is blocked, TCP is chosen within 300 ms plus the TCP+TLS handshake time).
- Security cells: revoked or tightened → affected connections closed immediately; local-policy
  block → snapshot `Applied`, target `not_ready(blocked_by_local_policy: <ip:port>)` and no dial
  attempt observed at the target; after `rpmgr policy allow-target` and the reload the target becomes
  `ready` without a new revision.

**Chaos tests** (nightly): random process kills, packet loss and reordering bursts, latency spikes,
controller database restarts, and clock jumps, while a load generator checks integrity and the
"0 resets on unchanged routes" invariant.

- **As built (`TestChaos`):** routes on each transport, through both gateways, carry a load
  generator's traffic, which fails the test on any byte that comes back changed. A seeded random
  sequence of events runs for six minutes; `E2E_CHAOS_SEED` repeats a run and
  `E2E_CHAOS_DURATION` changes its length.
- **Soft events:** controller restarts, clock jumps of up to five minutes either way, and latency
  spikes. A connection held through one gateway and one connector must survive each of them.
- **Hard events:** gateway and connector kills, and loss and reordering bursts. These may reset the
  connections through the process they hit. Afterwards every route answers again.
- **Hand-off events** (Phase 2): restarts with socket hand-off of a gateway and a connector, which
  count as soft events, and a kill of the new process during one, after which the old process must
  still serve.

**Where the cells run.** The in-process integration tests live in `internal/itest`, the container
tests in `test/e2e` (Docker Compose, `tc netem`, IPv4 and IPv6). The browser tests of the web UI
live in `web/e2e` and run with Playwright against an all-in-one in the process of `test/webe2e`. The
browser trusts the key of that all-in-one's UI certificate only; it does not ignore certificate
errors. Every component of an in-process test, and every service of the API tests, logs at the debug
level to a sink that fails the test when a line holds a secret (`TestSecretsNeverLogged`). Each
feature adds its cells to the per-PR subset when it is built; the nightly run covers the full
cross-product. [R] As built (`TestMatrix`, `E2E_FULL=1` in the nightly run):
- **A cell per scenario:** a tcp, a udp, two http routes (HTTP/1.1, HTTP/2 and WebSocket clients;
  gRPC to an h2c upstream) and a `tls_passthrough` route, each on `auto`, `quic` and `h2`. Both
  connectors serve them, and both gateways are checked.
- **Scenarios run:** steady state, unrelated and same-route changes, route removal, gateway drain
  and kill, controller down, controller restore, tightened access, and the local-policy block and
  reload.
- **Their own per-PR cells:** connector revocation, which would leave one connector for the rest,
  and UDP blackholed mid-session, which needs a connector without `h2` links: its window budget
  leaves no room for an `auto` link's fallback to TLS next to an `h2` link.
- **`apply_status`:** checked by the in-process tests, which have the API.
- **A TLS-intercepting proxy** (`TestWSS_InterceptingProxy`): a third connector, which trusts the
  proxy's root, reaches nothing but mitmproxy; UDP and direct TCP to the gateways are blocked.
  Routes on `auto` and `wss` carry 1 MiB each way intact through both gateways, and the proxy's
  addon finds none of the plaintext in the WebSocket messages it relays; a route pinned to `h2` is
  never served. With the controller intercepted too, the connector takes a new route through a
  data session; without the proxy's root it refuses the outer TLS and serves nothing.
  [VB-21](13-roadmap.md#verification-backlog) runs the same cell against a real corporate proxy.

Cells that need a controlled clock (certificate expiry and grace re-authentication, clock skew) run
in-process with real traffic and a fake clock. Clock jumps in chaos tests use the clock-offset hook
of the `rpmgrtest` build: the roles add the duration in the file that `RPMGR_TEST_CLOCK_FILE` names
to their clock. Before the public API exists, end-to-end tests seed their configuration with the
`rpmgrtest` seeding command ([D60](14-open-decisions.md#security-defaults)): `rpmgr testseed`
creates gateways with their enrollment tokens and sets their WSS hostnames, creates connector
tokens, and tcp, udp, tcp_udp, http and tls_passthrough routes (http routes with verified domains,
uploaded certificates and HTTP, h2c or verified HTTPS upstreams), sets a route's IP access rules,
changes routes and revokes identities, writing next to the running controller through configuration
transactions. The per-PR subset runs every Phase 1 route type, the local-policy block and reload, a
tightened access policy, mixed transports on one connector, UDP blackholed mid-session and WSS
through a TLS-intercepting proxy; NAT rebinding is not covered yet. `check-go.sh` vets the
`rpmgrtest` build and runs the tests of its packages, golangci-lint lints it, and a test of the
release build checks that no test-only command exists there.

### Upgrade test

`TestUpgrade` in `test/e2e` upgrades an installation from an earlier release to the build under
test, in the order of [10](10-operations.md#upgrades-and-version-skew), under live traffic.

- **Running it:** `E2E_UPGRADE_FROM=<git revision>`, normally the previous release's tag, runs only
  this test. Both builds are the `rpmgrtest` build of their revision, so the earlier release seeds
  its configuration as the other cells do. They report versions of consecutive minors: the tag's
  version, or 0.1.0, and the next minor. `E2E_UPGRADE_FROM_VERSION` and `E2E_UPGRADE_TO_VERSION`
  override them.
- **Across a major release:** with `E2E_UPGRADE_FROM_VERSION=0.7.0` and
  `E2E_UPGRADE_TO_VERSION=1.0.0` the same test checks that a 1.0 controller serves the agents of
  the last 0.y release until they are upgraded
  ([10](10-operations.md#upgrades-and-version-skew)); the v1.0.0 release candidate runs it from
  the last 0.y release. `TestControlSession_AgentsOfTheLastMinorAcrossTheMajor` checks the window
  in process.
- **Before the upgrade:** the earlier release runs:
  - tcp routes on each transport value, served by both connectors through both gateways;
  - a udp route;
  - an http route with an uploaded certificate;
  - a route whose access rules deny the client;
  - fixture data, created through the earlier release's API and `rpmgr user reset-password`: the
    first user, an Operator with an authenticator, an API token, an ephemeral enrollment token, a
    trusted domain, an access policy with basic auth, mail and ACME settings, and a connector that
    ran and was then decommissioned. The test records both audit chains last.
- **The upgrade:**
  1. The controller, after `rpmgr backup`, migrates its database at start.
  2. Each gateway is drained while the other serves; a test load balancer takes it out of
     rotation first.
  3. Each connector restarts.
- **Assertions:**
  - Throughout, new connections carry 64 KiB each way through the routes, and none may fail or
    come back changed.
  - A connection held through the other gateway survives the controller and gateway upgrades. Only
    a connector's restart may break the connections held through it.
- **With the hand-off** (Phase 2; slices 17.4 and 17.8, `test/handoff`, `check-handoff.sh`): one
  container runs the controller, a lone gateway, an all-in-one and the services, two more run a
  connector each. Every process of the hand-off starts from the build `HANDOFF_FROM` names, and
  `SIGUSR2` hands it over to this tree's build. A pull request starts from the code under review
  (`HEAD`, the default), the nightly run from the last release tag (`release`: `git describe
  --tags --abbrev=0 --match 'v*'`, which must have the hand-off), both strict; this refines
  D155 point 4 ([D159](14-open-decisions.md#engineering)). The hand-off is
  replaced at the same path, without systemd (the unit paths are tested by the install script and
  updater tests and by the real-world run). New TCP and HTTP connections,
  a UDP flow and a connection held across the hand-off run throughout
  ([03](03-connections.md#restarts-with-socket-hand-off-phase-2)):
  - **Lone gateway**, connectors on `auto`: the old process drains and exits at the hand-off drain
    or when its connections end, the new one has the connectors' sessions over TCP at once and
    none over QUIC while the old one holds the UDP port, the UDP flow answers without a silence
    until the old process exits and starts again in the new one, the held connection survives, and
    the connectors return to QUIC at the re-probe (shortened to 15 s by `RPMGR_TEST_REPROBE`, an
    `rpmgrtest` hook). No connection may be refused or reset (D127, D159); a route that only the
    connector pinned to QUIC serves is not judged: it has no session until the old process exits.
  - **Lone gateway, a connector pinned to QUIC:** it has no session with the new process until the
    old one exits, and reconnects then; its route answers again.
  - **All-in-one:** the same load; the admin listener and the controller are the new process's.
  - **Connector** (#1187): the connector of the pinned route, started from `HANDOFF_FROM` with its
    admin listener on, under load on that route. The hand-off succeeds, the new process answers
    `/readyz` on the admin listener, and the old one exits. From this tree the admin listener is
    handed over, the held connection survives and no connection is refused or reset; from 0.3.0
    or 0.4.0, which hand none over, the old process's drain is ended, so only the load and the
    admin listener are judged.
  - **Backoff:** a connector whose gateway is gone redials with a growing delay.
  Not covered yet: a chaos step that kills the new process during the hand-off.
- **Afterwards:**
  - the database has no pending migration and keeps every route;
  - every agent runs the new version and has applied the configuration of the controller's epoch;
  - every route, the certificate and the access rules work as before;
  - through the new version's API: both users sign in, the Operator only with an authenticator
    code, and keep their roles; the API token works within its scopes; both audit chains verify
    and keep every earlier entry; the decommissioned connector stays revoked, and its identity
    cannot connect; the enrollment token, domain, policy, certificates and settings read back
    unchanged.
- **A database the new version does not know:** for example, one made before the Phase 1 baseline
  of [06](06-data-model.md#migrations). The controller refuses to start, and the test fails at the
  controller step.
- **First real run:** between v0.1.0 and the next Phase 1 release, as a release candidate test of
  [RELEASING](../RELEASING.md#release-process). Until then it runs between commits.

## Benchmarks

The benchmark suite proves or disproves the targets in
[03-connections.md](03-connections.md#performance-budget). It also shows how the two transports
compare, which the documentation turns into a recommendation per kind of network; the default
transport itself is a setting ([ADR-0004](adr/0004-quic-default-transport-policy.md), D45).

**Testbed** (the reference testbed, D30): three short-lived 2-vCPU cloud VMs — **client**,
**gateway**, **connector + service** — with `tc netem` on the gateway↔connector link, run once on
x86-64 and once on arm64; plus a **Raspberry Pi 5** as connector for the CPU-constrained case. The
suite is the harness of spike S1 (tag `spike/s1`, [S1](spikes/S1.md)), moved to `bench/` in Phase 1
as a load generator that drives real `rpmgr` processes.

**Until the reference testbed runs** (VB-20, before v1.0.0), the suite runs on GitHub-hosted x86-64
and arm64 runners with `tc netem`, started by hand. Phase 1 measures the targets there; the results
are recorded as runner measurements, each missed target gets a recorded decision, and the release
regression check compares runner baselines and is reported, not blocking, for v0.x releases
([D49](14-open-decisions.md#project-and-process)).

**Over the internet:** the [internet run](../test/internet/README.md) measures the throughput,
setup, HTTP and UDP workloads between two cloud VMs, direct and through each transport, and soaks a
release candidate for three hours with disturbances. Two VMs and one path are not the reference
testbed: its numbers are indications, recorded with the place and time they were measured.

**As built** ([bench/README.md](../bench/README.md)):
- **Topology:** `bench run` starts a controller, a gateway and two connectors of the `rpmgrtest`
  build in Docker containers on one host, seeds their routes with `rpmgr testseed` and shapes the
  gateway↔connector link with `tc netem`.
- **Fresh sessions per cell:** once the link is shaped for a cell, the connectors restart, so that
  each cell's data sessions are made on its RTT and loss, as an installation's are on its path. A
  QUIC session keeps the smallest RTT it ever saw, and quic-go's hybrid slow start takes any later
  rise for queueing: a session made before netem added its delay ended slow start at once and ran
  at a tenth of its rate.
- **Workflow:** `bench` is started by hand with a profile: smoke, standard (RTT 1 and 80 ms, loss
  0 and 1 %) or full (the axes below). It runs on an x86-64 and an arm64 runner and uploads the
  measurements, the host's details and a summary with the targets of 03 and the regression check
  against `bench/baselines/`; a run that reaches its time limit still uploads the measurements
  written so far.
- **Scaled down on one runner:** in the full profile, 20 idle connectors, and 1 000 routes in the
  configuration-change workload.
- **CPU:** read as each process's CPU time, not with `perf stat`.
- **VB-18:** the share of new connections a connector gets while its session's writers are blocked
  is a workload of its own.
- **GSO and the UDP buffer settings:** chosen per run, not crossed within one.
- **Not here:** the Raspberry Pi 5.

| Axis | Values |
|---|---|
| RTT | 1, 20, 80, 200 ms |
| Loss | 0, 0.5, 1, 2 % |
| Systems | direct (no tunnel), rpmgr over QUIC, rpmgr over TLS + reverse HTTP/2 |
| Host settings | GSO on/off, UDP buffer sysctls applied/not applied ([03](03-connections.md#host-tuning-applied-by-the-installer)) |

**Workloads**

| Workload | Measures | Target in 03 |
|---|---|---|
| iperf3, 1 stream | Single-stream throughput | ≥ 80 % of a direct TCP connection at 0 % loss, for each transport |
| iperf3, 32 streams | Aggregate goodput under loss | QUIC ≥ 1.5 × the TCP + h2 transport at 1 % loss |
| Connect + echo at 1 000 connections/s | Connection-setup latency p50/p99 | p99 ≤ 1 × RTT + 2 ms |
| HTTP/2 through a route, with a direct HTTPS reference | Requests/s and p50/p99 against the direct service | — (baseline) |
| UDP at 1 200-, 1 400- and 3 000-byte payloads | Packets/s, loss, echo RTT p50/p99, share sent on the oversize path | — (baseline) |
| 4 routes, one saturating | Per-route goodput, per-stream Jain index, setup p99 under load | — (baseline) |

The direct HTTP reference, the UDP echo RTT and the four-route fairness workload come from the
Phase 2 local study ([ADR-0004](adr/0004-quic-default-transport-policy.md#phase-2-study-http-udp-and-many-route-performance-local-indicative));
a local run is indicative, as [bench/README.md](../bench/README.md) says.
| 10 000 idle connectors on one gateway | Memory and CPU at idle | — (baseline) |
| 1 configuration change/s under load | Snapshot apply time, resets on unchanged routes | apply p99 ≤ 2 s for 1 000 routes; 0 resets |
| `SIGKILL` gateway, then controller, under load | Recovery time, lost connections | — (bounded by 03 failure modes) |

**Measurements**: throughput and latency from the tools; CPU cycles per byte via `perf stat` on the
gateway and connector, recorded per Gbit/s as a baseline for the release regression check
([03](03-connections.md#targets-t)); memory via the runtime metrics; GSO and buffer status via the
`rpmgr_quic_*` metrics ([10](10-operations.md#observability)).

**When**: the benchmarks run on the reference testbed, started by hand, **before every release**:
the full matrix, plus a regression check against the last release's baseline. A regression of more
than 10 % blocks the release ([RELEASING](../RELEASING.md#release-process)). Nightly CI runs on
GitHub-hosted runners, whose shared VMs are too noisy for a performance gate, so it runs correctness
only (end-to-end matrix, chaos tests, long fuzzing). **Results are recorded with the release**, and
a missed target is recorded, not hidden.

## Security testing

| Control | How it is tested |
|---|---|
| **Static analysis** | `golangci-lint` with `gosec`, plus `forbidigo` rules that fail the build on: `InsecureSkipVerify` anywhere outside test helpers (tests use a generated test CA instead), but for the exception of [ADR-0017](adr/0017-upstream-tls-verification-modes.md), `UpstreamTLS.config` for a target its user marks unverified or pins by key, which `tools/bannedapi` allows in that function of the rpmgr module alone (the connector's `readCertificate` of [ADR-0018](adr/0018-pin-the-key-a-target-presents.md) sets the field in a composite literal, which forbidigo does not see; gosec and `tools/bannedapi` do, and allow it there alone), `math/rand` in packages handling keys, tokens or nonces, `secret.Value.Reveal()` outside an allow-listed set of packages ([04](04-security.md#secrets-at-rest-and-in-logs)), `privacy.DecisionContext` outside `internal/store`, because it skips Ent's privacy policies ([06](06-data-model.md#tenancy-enforcement)). |
| **Dependencies** | `govulncheck` on every PR and nightly; `npm audit` of the web UI on every PR; dependency updates via Dependabot with the same CI gates. |
| **Repository hygiene** | OpenSSF Scorecard; CI actions pinned by commit SHA; protected default branch. |
| **Secret scanning** | gitleaks in CI (and as an optional pre-commit hook), with custom rules for the token prefixes `rpmgr_enr_`, `rpmgr_pat_`, `rpmgr_sat_`, `rpmgr_ses_`, `rpmgr_prs_`, `rpmgr_inv_` (checksum makes matches reliable, [04](04-security.md#tokens)) and for private keys. |
| **TLS configuration** | Every `tls.Config` and `quic.Config` is built by a small set of constructors; tests assert TLS 1.3 only for internal sessions, client certificates required where specified, no `InsecureSkipVerify`, `Allow0RTT` false and no `ListenEarly`/`DialEarly`, `Renegotiation` never set, and every rpmgr check in `VerifyConnection`, none in `VerifyPeerCertificate` ([03](03-connections.md#properties-common-to-all-rpmgr-internal-sessions)). |
| **Security regression tests** | One test per security control listed below, named after the control. Examples below. A CI check lists every named test below that applies to the current phase, clause by clause, with the clauses of later phases named as deferred, and fails when one is missing from the code ([D61](14-open-decisions.md#project-and-process)): the registry `.github/scripts/security-tests.txt` marks each test pending (with its Phase 1 slice and issue), done, or of a later phase, and the PR that implements a test marks it done. |
| **Test-only code** | Test root keys, the end-to-end seeding command and fault hooks (an agent that rejects snapshots, a clock offset) exist only under the build tag `rpmgrtest`; release builds refuse it ([D60](14-open-decisions.md#security-defaults)). |
| **Fuzzing** | See [Test strategy](#test-strategy); crashers are committed as regression inputs. |
| **Authorization** | Cross-tenant leak suite and annotation completeness test ([Database tests](#database-tests)). |
| **External review** | Sought before 1.0 (paid or sponsored); not a release gate (D28). Before 1.0 a documented self-review: threat model checked against the code, review of every security-sensitive package, a fuzzing campaign. The v1.0.0 release notes state whether an external review happened; its findings are tracked to closure. |

Examples of security regression tests:

| Test | Asserts |
|---|---|
| `TestNoReplayableHandshake` | A recorded control-session handshake replayed later does not yield a session (TLS 1.3, no 0-RTT) |
| `TestRejectsUnpinnedCA` | Enrollment and sessions fail against a server whose root does not match the pin |
| `TestRelaySeesCiphertextOnly` | Bytes observed at the gateway relay for a private service never contain the plaintext test pattern |
| `TestTokenScopesBoundedByCreator` | Minting a token with permissions the creator lacks fails; expiry > 1 year fails |
| `TestShellRequiresOwnershipGrantAndOptIn` | Shell open fails for another org's connector, without a grant, without host opt-in, without step-up, with a wrong Origin |
| `TestUnverifiedDomainRejected` | Creating a route on a hostname outside the org's verified domains fails |
| `TestBadSnapshotKeepsLastKnownGood` | A snapshot that fails preparation leaves all existing routes serving traffic |
| `TestSecretsNeverLogged` | Running the full integration suite at the debug level with a log sink that fails on any known secret value, a private key, or a token prefix followed by its random part |

Regression tests of the gateway cache and the WAF (Phase 3, [17](17-cache-and-waf.md),
[D172](14-open-decisions.md#engineering), [D173](14-open-decisions.md#engineering)). Their slices
register them as `p3` until they are scheduled, and the CI check lists them as deferred:

| Test | Asserts |
|---|---|
| `TestCache_NeverServesResponseStoredForAuthorization` | A response made for a request with `Authorization` or `Cookie` (not the gateway's own consumed credentials) is neither stored nor looked up: a later anonymous request is a miss, and a request with credentials never gets an object stored for another |
| `TestCache_NeverStoresForbiddenResponses` | A response with `Set-Cookie`, `private`, `no-store` or `Vary: *`, and the response of a request with `no-store`, is never stored, by the strict cache and under every cache rule alike |
| `TestCache_HitNeverBeforeAccessPolicy` | With an object stored, a visitor the access policy denies (IP, rate limit, require-header, basic auth or OIDC) gets the policy's refusal and never the object; a tightened policy ends hits at once |
| `TestCache_KeyNeverSharedAcrossRoutesOrOrgs` | The same URL on two routes, two hostnames or two orgs makes separate objects; a `Host` header the client chose and the headers the gateway adds change no key |
| `TestCache_WafRunsBeforeCache` | A request the blocking WAF refuses is refused although its URL is cached; a request scored over the threshold in detection mode is served but its response is not stored |
| `TestCache_PurgeNotUndoneByInFlightResponse` | A response whose origin request began before a purge of its key or route is sent but not stored |
| `TestCache_PurgeReachesOfflineGatewayOrEmptiesIt` | A gateway offline during a purge applies it on reconnect from the replay, and empties its whole cache when the purge log cannot cover its gap or the database epoch changed |
| `TestCache_ObjectListOnlyOwnOrg` | The object list and lookup return only objects of routes of the caller's org, named by the controller from the session and not by the request; the Instance Admin gets totals and no object; another org's gateway or route is `NOT_FOUND` |
| `TestCache_PurgePermissions` | A Viewer cannot purge; an Operator purges a URL, a prefix and a route and not everything of the org; an Admin purges everything; each purge is audited without the query values |
| `TestCache_IgnoreCookiesRuleNeverStoresSetCookie` | Under a rule marked ignore cookies, a response with `Set-Cookie`, `private` or `no-store` is never stored, and a request with `Authorization` still bypasses the cache |
| `TestCache_IgnoreCookiesRuleDoesNotForwardCookie` | Under a rule marked ignore cookies the origin never receives the request's `Cookie` on a miss, the key is the same with and without a cookie, and a path the rule does not match still bypasses on a cookie; only an Admin can set the flag |
| `TestWAF_OrgCannotGoBelowEnforcedFloor` | An org, gateway group or route cannot set a mode, a paranoia level or a threshold below the instance floor, nor exclude a protected rule or tag; the compiled snapshot never holds a profile below the floor |
| `TestWAF_CustomRulesOnlyInstanceAdmin` | Only the Instance Admin, with a step-up, writes custom rules; text that includes a file, runs a program, keeps state across requests, changes engine settings or uses an ID outside the reserved range is refused by the controller and again by the gateway |
| `TestWAF_BlockingNeedsDetectionFirst` | A scope whose effective mode is `off` cannot be set to `blocking`; detection never blocks a request; a blocked request gets the block page with the request ID and no rule |
| `TestWAF_HitsNeverHoldMatchedData` | A hit, a log line, a metric label and an event never hold a matched value, a request body, a query string or a header value, whatever the rule matched |
| `TestWAF_GatewayWithoutCapabilityGetsNoWafRoute` | A gateway without `http.waf` gets no route whose effective WAF mode is not `off`, and the route status names the capability |
| `TestWAF_RuleSetNeverDownloaded` | The gateway makes no request to fetch rules, and the embedded CRS matches the hash pinned in the repository |
| `TestWAF_HitsIsolatedPerOrg` | The hits, exclusions and counts of one org are never readable by another org or, as hits, by the Instance Admin |

Regression tests for design-review findings:

| Test | Asserts |
|---|---|
| `TestEnroll_BundleWithExtraRootRejected` | A trust bundle containing the pinned root plus an extra root: only the pinned root is kept; a controller presenting a chain to the extra root fails enrollment; later roots from the `Enroll` response, `Welcome` or a snapshot are accepted only if cross-signed by a trusted root ([03](03-connections.md#trust-roots-in-welcome-and-snapshots)) |
| `TestH2_ConnectorInitiatedStreams` | On the reverse-HTTP/2 transport the connector never opens a stream: the session control stream is the gateway's first request, and `RELAY_OUT` / `CONTROL_PASSTHROUGH` work via `OpenRequest{open_id}`; the gateway never blocks at `MaxConcurrentStreams` |
| `TestTLS_WrongGatewayIDRejected` | A connector dialing gateway G1 (`ServerName` `<G1>.gateway.<td>`) rejects a valid certificate of gateway G2 from another group or org; no client uses `InsecureSkipVerify` |
| `TestDenyList_AppliedDespiteRejectedSnapshot` | An agent that rejects a malformed snapshot still applies a later `DenyListUpdate`; the deny-list never shrinks on a `db_epoch` change |
| `TestOTA_ReplayedOldManifestRejected` | A genuinely signed manifest with a lower `seq` is refused; the floor can be lowered only by a higher `seq`; the service user cannot write the binary or `/var/lib/rpmgr-update/` |
| `TestOTA_FreshHostReplayRejected` | On a freshly installed host that never updated, an old, genuinely signed manifest (lower `seq`) is refused: floor and `seq` were initialised at install time from the running version and its release `seq`; on a host `rpmgr setup` set up without a script (floor only, `seq` 0), a manifest of an older version is refused whatever its `seq` |
| `TestOTA_SignedDowngradeAccepted` | A newly signed manifest with a higher `seq` that lowers the floor installs an older version; replaying any older manifest (lower `seq`) is refused; the automatic rollback to `.prev` after a failed health check works although `.prev` is below the floor |
| `TestOTA_StagedFileSwapTOCTOU` | While the updater runs, the service user replaces the staged artifact or plants a symlink; the updater reads through `openat2(RESOLVE_NO_SYMLINKS \| RESOLVE_BENEATH)`, verifies its root-only copy and installs only that copy, or aborts |
| `TestOTA_HostileStagingRefused` | A symlinked staging **directory**, a FIFO, a device file, or a file larger than the manifest's size or the updater's cap ([03](03-connections.md#timeouts-keepalive-and-backoff)) is refused without hanging or filling the disk |
| `TestOTA_CrossFilesystemInstall` | With `/var` and the binary's directory on different filesystems, the update succeeds: the verified copy is written as `.rpmgr.new` in the target directory, fsynced, re-hashed and renamed there (no `EXDEV`) |
| `TestOTA_UpdaterHonoursPolicy` | With `auto_update: off` in `policy.yaml`, or a policy file that does not parse or that others may write, the root updater refuses a staged update even if the agent staged it; rollback happens when a role's `/readyz` (control session + applied snapshot) is not ready within the readiness window of [03](03-connections.md#timeouts-keepalive-and-backoff), or its service fails or restarts in a loop before; a version rolled back is refused until a manifest with a higher `seq` offers it (D120) |
| `TestOTA_ControlPlaneBackupAndRestore` | The root updater of a controller or all-in-one takes a backup first and refuses, changing nothing, when it fails or when the database is PostgreSQL ([D158](14-open-decisions.md#engineering)); a hand-off that fails before the migration leaves the old process serving and restores nothing; a failure after the migration stops the role, restores the backup with the previous binary and starts it, status `rolled_back`; a restore that fails leaves the role stopped, never the previous binary on a newer schema (`rollback_failed`) |
| `TestRestore_RevocationsReapplied` | After restoring a backup taken before a certificate revocation, an API-token revocation, a member removal and a password change, all stay in effect (revocation log); restoring the same backup twice yields two different `db_epoch`s |
| `TestRestore_IncompleteLogFailsClosed` | With a broken sink hash chain, or an unreachable local log of a replica that reported an unshipped backlog: all API tokens and service accounts are suspended, all sessions invalidated, users must reset passwords and re-verify MFA, and the instance is in read-only restore review; entries present only in a reachable replica's local log are merged and re-applied |
| `TestRestore_OrgOwnerCannotEndInstanceReview` | During restore review an org Owner can re-confirm only their own org's memberships and roles and cannot end the instance-wide review; only the Instance Admin's `rpmgr restore confirm` on the controller host ends it |
| `TestRevocation_EnforcedWhileSinkDown` | With the shared sink unavailable, revoking a connector, removing a member and changing a password are committed and enforced immediately; the entries are in the replica's fsync'd local log; the "revocation log not yet off-host" alert fires and clears after shipping; sink sequence numbers have no gaps (conditional create of `<seq>`) |
| `TestDenyList_PersistedAcrossGatewayRestart` | A gateway restarted while the controller is down loads its persisted deny-list before accepting sessions and refuses a revoked connector whose certificate is still within its validity; a `DenyListUpdate` with a lower version or after a new `db_epoch` never removes an unexpired entry; entries disappear after the covered certificate's `NotAfter`; a digest mismatch in the control-session `Hello` triggers a resend |
| `TestEnrollReplace_TokenBoundToConnector` | A re-enrollment token minted for connector A cannot replace connector B; minting it requires step-up; after replacement the old certificates are revoked **by serial** and the new certificate keeps working |
| `TestBasicAuth_HashOncePerTTL` | Repeated requests with the same valid credentials cost one argon2id verification per 5 min (HMAC cache hit); failed attempts are rate-limited per client IP before hashing; concurrent hashing is capped per gateway |
| `TestBasicAuth_CacheScopedToPolicy` | A credential cached for org X's route on a shared gateway does not authenticate on org Y's route; ("al","ice1") and ("ali","ce1") produce different keys; tightening the policy flushes the cache immediately |
| `TestPrivateUDP_GatewaySeesCiphertextOnly` | Private UDP over the relay travels as frames inside `rpmgr-e2e`; no gateway-visible DATAGRAM frame carries private payload, and the test pattern never appears at the gateway |
| `TestFlowControl_StalledStreamsDoNotFreezeSession` | Three (or more) stream peers stop reading; other streams on the same session, including the session control stream, keep flowing; when unread bytes of streams without read progress for ≥ 30 s exceed 50 % of the connection window, those streams are reset oldest-first until below the threshold; the session is never taken out of service by application-level pings alone |
| `TestFlowControl_PausedClientNotResetWithoutPressure` | A suspended ssh client, a paused download and a slow consumer apply backpressure for minutes without window pressure and are not reset (only the route idle timeout applies) |
| `TestFlowControl_ResetStreamEndsRelayOnBothEnds` | On a data session of either transport, a relay blocked writing to a target that does not read stalls its stream; when the rule resets it, the relay ends at once, the target connection is closed with a reset and the peer's end of the stream sees the reset, instead of the stream holding window credit for ever |
| `TestH2_AdmissionUnderBudget` | Reverse-HTTP/2 sessions are admitted against the process-wide window budget; when it is tight, new h2 sessions get smaller windows instead of exceeding the budget; public `h3` cannot consume the tunnels' QUIC budget share |
| `TestGateway_PerGatewayTunnelEndpoints` | Connectors dial each gateway of a group at that gateway's own `tunnel_endpoints` (and own WSS hostname) with `ServerName` `<gateway-id>.gateway.<td>`, and hold a session to every gateway; a group-level DNS/anycast name is never used for data sessions |
| `TestGateway_UncleanPathRefused` | A request path with an empty, `.` or `..` segment (also with `;` parameters), a `\` or a control character, percent-encoded or not, is refused with 400 over HTTP/1.1, HTTP/2 and on port 80 before a route is chosen, so it never reaches an upstream through a broader route than the one its clean form belongs to; clean paths, encoded letters and slashes included, are routed as before (#813) |
| `TestOpenRequest_Semantics` | On the TCP transport an `OpenRequest` is answered by `OpenRejected{open_id, code}` or a gateway-opened stream whose `StreamOpen` carries the `open_id` and the result; the connector writes no `StreamResult` on it; duplicate `open_id`s are rejected; an unanswered request times out after 10 s |
| `TestH2_ConnectorFINKeepsClientDirection` | On the TCP transport, after the connector's in-band FIN the gateway reads EOF (not a reset) and every byte the client still sends reaches the service; the connector never ends the HTTP response while the request is open ([S2](spikes/S2.md)) |
| `TestH2_ResetReturnsConnectionWindow` | With the connection window exhausted by stalled streams, resetting them on the gateway (cancel and close the response body) returns their unread bytes, and new streams and the control stream flow again |
| `TestH2_IdleStreamMemoryBounded` | With `MaxReadFrameSize` 16 KiB on both ends, 10 000 open idle streams on one session use less than 100 KiB per stream for both ends together (S2: 62 KiB) |
| `TestReauth_ExpiredWithinGrace` | Via SNI `reauth.controller.<td>`, a certificate expired less than 30 days ago is re-issued after a lost `Renew` response and after a restore; one expired longer, a revoked serial or a revoked identity is refused; the normal control endpoint never accepts an expired certificate |
| `TestReauth_SupersededSerialRefused` | After a newer serial of the same identity was seen in an authenticated session, `Reauth` with an older (leaked or cloned) certificate is refused, also after a restore (supersession marks re-applied from the revocation log) |
| `TestStatelessReset_DetectedWithinPingInterval` | After a gateway restart with the persisted reset key, an idle connector detects the dead session within 15 s (padded ≥ 64-byte session `Ping`), not after the 30 s idle timeout |
| `TestDNS_ForeignRecordNeverModified` | Over generated zones and source changes, the DNS job never updates or deletes a record outside its ledger; a foreign A, AAAA or CNAME at a desired name, or a foreign record next to a desired CNAME, yields `conflict` and no write |
| `TestDNS_CrossOrgPublishRefused` | A route hostname, DNS name or pending claim of org B under org A's managed zone produces no record and no challenge TXT in org A's zone; a nested claim approved by the Instance Admin does not change that |
| `TestDNS_PendingZoneIsNotProof` | Importing a `pending`, `partial` or `secondary` zone fails; a TXT record visible through the API but not at the authoritative nameservers does not verify a claim |
| `TestDNS_CrashRelinksByMarker` | A crash after the provider call and before the commit leaves a `creating` row; the next pass links the record by its marker instead of reporting a conflict; a marker-only record without a ledger row is `orphaned` and never deleted |
| `TestDNS_RestoreStartsHeld` | After a restore, every managed zone is `held`; the plan lists records created after the backup as orphaned and deleted ones as creates; nothing is written before approval; with `--dns-disabled` nothing is written at all |
| `TestDNS_DeletionGuard` | A pass removing the address records of more than `delete_threshold` names holds the zone; replacements do not count; `delete_threshold = 0` holds on every removal; an approval with a stale plan hash fails with `PLAN_CHANGED` |
| `TestDNS_FailStatic` | With the provider unreachable, rate-limited or refusing the token, no record is deleted or changed and published names stay published; the next successful pass converges |
| `TestDNS_RateBudgetAndRetryAfter` | The job and DNS-01 together stay within the per-provider budget; after a 429 no call is made before `retry-after`, also by the other replica; the budget is one database row per provider ([D164](14-open-decisions.md#engineering)) |
| `TestDNS_BatchFallbackPerRecord` | A batch with one invalid record fails all-or-nothing at the fake API; the retry applies every other record and marks only the failing name `error` |
| `TestDNS_LeaseCheckedBeforeBatch` | A replica whose `dns` lease expires within the safety margin sends no batch; after takeover the new holder starts with a full pass |
| `TestDNS_ProxiedOnlyForHttp` | `dns_proxied` is refused on zones that do not allow it; tcp, udp and `tls_passthrough` hostnames and DNS names are never proxied; a hostname whose `http` routes disagree keeps its published proxy state |
| `TestDNS_ReservedNamesNeverWritten` | The controller's public URL and aliases, the agent endpoints and `_acme-challenge.*` names are never written, even when a route or DNS name asks for them |
| `TestDNS_TokenWriteOnlyAndBaseURLFixed` | The provider token is never returned by any API, export or log; a release build has no setting or flag that changes the Cloudflare API URL |
| `TestGateway_CFConnectingIPOnlyForProxiedFromCloudflare` | `CF-Connecting-IP` sets the client address only for `dns_proxied` routes and only from a peer in the Cloudflare ranges of the snapshot; from any other peer, or on another route, it is ignored and IP rules see the TCP peer; `X-Forwarded-For` from Cloudflare peers is ignored; a peer outside the ranges follows the gateway group's trusted-proxy rule, so its `X-Forwarded-For` counts only from a trusted proxy ([D168](14-open-decisions.md#engineering)) |
| `TestTransport_PinnedRouteUsesPinnedSessions` | On a connector whose effective transport is `auto` (QUIC), a route pinned to `h2` is served only over the connector's h2 sessions and the other routes only over QUIC; the most specific level wins (route over connector over instance) ([03](03-connections.md#transport-selection)) |
| `TestTransport_PinNeverFallsBack` | With UDP blocked, a route pinned to `quic` is `not_ready(transport_unavailable: quic)` and no stream of it goes over h2, while a route on `auto` moves to h2 ([03](03-connections.md#transport-selection)) |
| `TestTransport_ChangeKeepsOpenConnections` | Changing the instance default, a connector's or a route's transport moves new user connections at once; open connections finish on their session; a session no route needs is closed only after its last stream; unchanged routes see 0 resets ([03](03-connections.md#transport-selection)) |
| `TestACME_ValidationWaitsForEveryGateway` | For HTTP-01 and TLS-ALPN-01 the CA is asked to validate only after every gateway serving the name acknowledged its `AcmeChallenge`; a gateway without a control session, or one that does not acknowledge within the deadline, fails the order without a validation request; gateways keep challenges in memory only and never read the database ([03](03-connections.md#service-sketch), [S6](spikes/S6.md)) |
| `TestACME_DNS01OnlyManagedZones` | Hostnames in managed zones are issued via DNS-01 through the zone's provider; other hostnames keep HTTP-01/TLS-ALPN-01; the challenge TXT is removed after issuance, and only on an exact match of its marker `rpmgr <trust domain> acme`; a `held` zone is used and a `disabled` zone refused; a hostname of another org never validates in a zone it does not own; a wildcard hostname is issued in a managed zone whatever `allow_wildcards` says and stays refused outside one; the controller's own certificate never uses DNS-01 ([D166](14-open-decisions.md#engineering), [D167](14-open-decisions.md#engineering)) |
| `TestPolicy_MetadataAlwaysDenied` | Targets 169.254.169.254, `fd00:ec2::254`, `100.100.100.200`, link-local fe80::/10 and IPv4-mapped forms such as `::ffff:169.254.169.254` are denied unless explicitly listed, even inside an allowed CIDR |
| `TestOTA_ChannelAndVariantEnforced` | A host with `update_channel: stable` refuses a manifest with `channel: prerelease`; a connector-variant install refuses a `full` artifact and a full install refuses a `connector` artifact, even when both are genuinely signed ([04](04-security.md#over-the-air-updates)) |
| `TestPolicy_AutoUpdateAndChannelDefaults` | With no policy file, the connector allows no target and the root updater behaves as `auto_update: auto` and `update_channel: stable`; the installer always writes `auto_update` explicitly ([04](04-security.md#connector-local-policy)) |
| `TestRevocationLog_SingleNodeWithoutSink` | On a single node without a sink, every revocation is enforced and appended to the local `revocations.log`; the UI shows the standing hardening warning and the "not yet off-host" alert never fires; a second controller replica refuses to start while no sink is configured ([04](04-security.md#revocation-log)) |
| `TestGatewayGroup_MaxFourGateways` | Adding a fifth gateway to a gateway group is refused by the store ([03](03-connections.md#multiple-gateways)) |
| `TestDomain_TrustedOnlyByInstanceAdmin` | Only the Instance Admin, with step-up, can mark a domain `trusted`; an org Owner cannot; a trusted domain still obeys global uniqueness ([04](04-security.md#route-and-hostname-ownership)) |
| `TestTXTVerifier_EgressGuard` | A TXT domain proof never queries a nameserver that the claimed zone names at a loopback, private, link-local, metadata, IPv4-mapped or NAT64 address, over UDP or TCP, while a public nameserver of the same zone still proves the claim; the claim's error names no address, nameserver or resolver ([04](04-security.md#route-and-hostname-ownership)) |
| `TestDomainProof_EgressGuard` | Without a proxy, an HTTP domain proof never connects to a loopback, private, link-local, shared, reserved or metadata address, also when the name resolves to one at the connect; the claim's error names no address, resolver or server text; a configured proxy is still used ([04](04-security.md#route-and-hostname-ownership)) |
| `TestTLS_VerifyConnectionOnResumption` | A resumed TLS 1.3 session runs `VerifyConnection` on both sides; an identity revoked after the first handshake is refused on resumption; a ticket is not resumed after its certificate expired ([S7](spikes/S7.md)) |
| `TestSPIFFE_TrustDomainExact` | A certificate whose URI SAN host is a sub-domain of the trust domain, which the name constraint admits, is refused by `VerifyConnection`; a URI or DNS name outside the trust domain is refused by the name constraints ([S7](spikes/S7.md)) |
| `TestReauth_NoSessionTickets` | The `reauth.controller.<td>` configuration issues no session ticket and resumes none, not even a ticket from `controller.<td>` ([S7](spikes/S7.md)) |
| `TestCSR_BoundToConnection` | `Enroll`, `Renew` and `Reauth` refuse a CSR without the connection's `tls-exporter` value, with an altered value, or captured on another connection ([S7](spikes/S7.md)) |
| `TestCompile_GatedRouteNeverReachesOldGateway` | A route that uses a gated feature never reaches a gateway whose `Hello` lacks the feature's capability, in any snapshot it compiles, while a gateway that announces it gets the route; the route status names the old gateway with `CAPABILITY_MISSING`, and after it reconnects with the capability it gets the route ([03](03-connections.md#versioning-and-capabilities), [D113](14-open-decisions.md#engineering)) |
| `TestGateway_ReservedPathNeverUpstream` | A request under `/.rpmgr/` on an http route hostname, in a percent-encoded form too, never reaches the upstream and gets the gateway's own answer; no header or trailer a client sends whose name starts with `Rpmgr-User-`, also spelt with `_`, reaches the upstream on any http route ([03](03-connections.md#http-routes)) |
| `TestRequireHeader_StrippedAndConstantTime` | A request without the required header or with a wrong value is 403; any of a rule's values admits; the header never reaches the upstream; the gateway holds only SHA-256 hashes and compares them in constant time; a rule on a non-http route denies everyone ([04](04-security.md#route-edge-rules)) |
| `TestRateLimit_ClientAddressNotSpoofable` | A per-client rate limit keys on the TCP peer, or on the forwarded address only from a trusted proxy, so a client cannot escape it with its own `X-Forwarded-For`; a full key table refuses new addresses and keeps limiting the ones it holds ([03](03-connections.md#access-policies)) |
| `TestPages_CustomPageCannotRunScript` | A custom page is served with a CSP that forbids script and every load from elsewhere; a hostile hostname, maintenance message or placeholder text is escaped, never markup; an oversized page is refused; the built-in page serves until a custom one is fetched ([03](03-connections.md#http-routes)) |
| `TestHealthCheck_ObeysLocalPolicy` | A health check of a target the connector-local policy blocks never dials it and marks it unhealthy; an HTTP check follows no redirect, reads at most the capped body, and verifies an https target as traffic does ([03](03-connections.md#target-health-phase-2)) |
| `TestHTTPConnect_OnlyOwnAuthorities` | A CONNECT listener routes only to the authorities of its own org's routes; another org's authority and an unknown one are refused alike, and a non-CONNECT request too; a `tls_basic` listener refuses plain CONNECT; `Proxy-Authorization` never reaches a target ([03](03-connections.md#http-connect-routes-phase-2)) |
| `TestWSS_InterceptorSeesOnlyInnerTLS` | Through a TLS-intercepting proxy, the data session's inner TLS 1.3 with mutual authentication completes only against the pinned root; the proxy's view, the WebSocket frames unmasked, holds the inner ClientHello but none of the session's contents; a wrong path is 404 and an upgrade without the inner handshake is closed ([03](03-connections.md#transport-selection)) |
| `TestRouteOIDC_SecretNeverLeavesController` | A route identity provider's client secret appears in no snapshot, gateway memory dump, log line, API answer or audit entry; gateways verify assertions with public keys only ([04](04-security.md#oidc-sign-in-on-routes)) |
| `TestRouteOIDC_AssertionBoundToBrowser` | An assertion is refused for another hostname, after its lifetime, with a bad signature, or in a browser whose state cookie does not match; a session whose claims a tightened rule no longer accepts is refused at once ([04](04-security.md#oidc-sign-in-on-routes)) |
| `TestRouteOIDC_NoOpenRedirect` | The controller refuses with an error page, never a redirect, a sign-in naming a hostname that is not one of the route's, a route of another org, a disabled route or one without an `oidc` rule; it redirects only to `https://<route hostname>/.rpmgr/oidc`; its `redirect_uri` is the fixed callback whatever the request says; after sign-in the gateway redirects only to a path on the same hostname, and a return value with a scheme, an authority, a leading `//` or `/\`, in encoded forms too, goes to `/` ([04](04-security.md#oidc-sign-in-on-routes)) |
| `TestLiveLogs_TicketSingleUseAndBound` | An `Attach` with a used, expired, unknown or another agent's ticket, or without an `Open`, is refused, and the operation fails at once; an operation ends at its deadline ([03](03-connections.md#control-session)) |
| `TestLiveLogs_RedactedOnAgent` | Token prefixes with their random part, PEM blocks, `Authorization` and `Cookie` values and `password=` pairs in a log message's text never leave the agent, also at the raised `debug` level; a slow viewer loses lines and never blocks the agent ([04](04-security.md#secrets-at-rest-and-in-logs)) |
| `TestLiveLogs_CrossOrgRefused` | A user of another org gets `NOT_FOUND` for an org's agent, a Viewer or Operator is refused, a shared-group gateway's log needs the Instance Admin, and through another controller replica the same holds ([04](04-security.md#roles)) |
| `TestWebhook_EgressGuard` | A delivery never connects to a loopback, unspecified, link-local, metadata, multicast or own address, in IPv4-mapped form too, nor after a DNS answer changes between check and dial, nor through a redirect or an `http` URL; a private range only once listed, and a listed range never admits an always-denied address ([04](04-security.md#webhooks-and-the-egress-guard-phase-2)) |
| `TestWebhook_SignatureAndReplayWindow` | Every delivery carries a valid `Rpmgr-Signature` over its timestamp and body; during a rotation both secrets sign and afterwards only the new one; a receiver using the documented check refuses a signature past the maximum age |
| `TestWebhook_EventsScopedToOrg` | An org's endpoint receives only that org's events, an instance endpoint only instance events, and an event's envelope holds no resource body and no secret ([07](07-api.md#webhooks-phase-2)) |
| `TestWebhook_ChatURLSealedAndRedacted` | The URL of a chat endpoint (Discord, Slack, Teams) is stored sealed and appears in no read, list, audit entry, event, log line or delivery error, a transport error that embeds it included; only its scheme and host are shown, and such an endpoint has no signing secret ([04](04-security.md#webhooks-and-the-egress-guard-phase-2), D162) |
| `TestWebhook_SecretWriteOnly` | A webhook secret is returned only when made or rotated; no read, list, export, manifest, log line or audit entry holds it |
| `TestAuditExport_StepUpAndOrgScoped` | An export without a step-up, or of another org's chain, is refused; the instance chain only for the Instance Admin; every export is audited ([04](04-security.md#audit-log)) |
| `TestAuditExport_TamperDetectedOffline` | `rpmgr audit verify-export` finds an edited, removed or reordered entry, a forged checkpoint and a wrong CA pin, and flags the unanchored tail |
| `TestAuditSink_BacklogNeverBlocksAppend` | With every sink down, appends commit at full speed; the backlog grows, the alert fires, and once a sink is back it ships every item from its cursor, also after a restart, without a gap |
| `TestAuditSink_RewriteDetectedAgainstSink` | A chain rewritten in the database under a checkpoint an object-storage sink holds fails verification against the sink, also when the database's own checkpoints were removed with it; a missing or altered object of the sink is reported; the sink's objects cannot be overwritten (412) and an object under a key that holds other bytes is never taken for the item |
| `TestHandoff_OnlyVerifiedBinaryGetsSockets` | A restart with socket hand-off starts only the installed binary: one owned by another user, writable by its group or others, in a directory others may write, or replaced by a symlink is refused and the old process serves on; no listening socket is ever reachable by another local process during the hand-off, and a trigger cannot name a binary or a descriptor ([04](04-security.md#socket-hand-off-phase-2), slice 17.3) |
| `TestHandoff_UnexpectedDescriptorsRefused` | The new process of a hand-off serves only the descriptors its manifest names and its boot file expects: an extra inherited descriptor, a socket of another type, address or state, and a manifest entry without its descriptor are closed or refused and logged, and nothing is served on them ([04](04-security.md#socket-hand-off-phase-2), slice 17.3) |
| `TestFirewall_OnlyBoundedPortsOpened` | The root helper of a gateway host's firewall opens only ports inside its bounds: a desired file that names port 22, a range that starts inside the maximum range and ends outside it, port 0 or 65536, a protocol other than `tcp` and `udp`, an unknown field, a second JSON value or more than the size limit runs no `ufw allow` for what is outside, refuses the file or the range and reports it ([04](04-security.md#host-firewall-for-port-pools-phase-2), D152 slice 2) |
| `TestFirewall_BoundsFileMustBeRootOwned` | The helper reads its bounds only from a regular file, in a directory, that root owns and that neither group nor others may write: a file or directory with another owner, a group- or world-writable mode or a symbolic link changes no rule and is reported as failed ([04](04-security.md#host-firewall-for-port-pools-phase-2), D152 slice 2) |
| `TestFirewall_OnlyOwnRulesTouched` | The helper deletes only `ufw` rules that carry its comment, by number: a rule of the operator's, also one for the same port and protocol, or one whose comment only contains the marker, survives every run, a switch-off and a failed run; its own rules go on a switch-off ([04](04-security.md#host-firewall-for-port-pools-phase-2), D152 slice 2) |
| `TestFirewall_GatewayWritesRangesOnly` | The gateway's firewall output is the desired file with ranges of its group's pools and nothing else: it runs no command, writes no other file and no range that no pool of its snapshot names ([04](04-security.md#host-firewall-for-port-pools-phase-2), D152 slice 3) |
| `TestPostgres_RequiresVerifiedTLS` | A DSN for a host that is not a literal loopback address or a Unix socket with `sslmode` of `disable`, `allow`, `prefer`, `require` or `verify-ca`, or with none, stops the controller at start, so does one host of several, and a server whose certificate names another host fails; the five downgrades are each refused or verified, never plain: a duplicate `sslmode` key (the last `disable`), `ssl=true` with `sslmode=disable`, a service file that sets `sslmode=disable`, a multi-host URL with one `disable` host, and `PGSSLMODE=disable` in the environment; roots come from `sslrootcert` or the system pool and never from `~/.postgresql/root.crt`; the name `localhost` is exempt only when every address it resolves to is loopback, and another name that resolves to loopback is not; `sslpassword` and `PGSSLPASSWORD` are refused; a password in the DSN, `PGPASSWORD`, a `.pgpass` file, `passfile=` or a service file is refused; a server newer than the newest tested major starts with a logged warning; no error and no log line holds the password or a DSN with one ([06](06-data-model.md#connecting-to-postgresql-phase-2), slice 8.2) |
| `TestMigrateDB_SecretsStaySealed` | After `rpmgr migrate-db` in every direction, every sealed column of the target holds the source's bytes, a canary secret appears in no output, log line or audit entry of the command, the command was given no KEK and the target opens only with the source's KEK; a DSN or a password as an argument is refused; a running controller on the source or target is refused ([06](06-data-model.md#copying-a-database), slice 8.4) |
| `TestKMS_CredentialsNeverLogged` | With the log at `debug` and every failure of Transit provoked (401, 403, 500, a timeout, a malformed body, an unreachable host), no token, role ID, secret ID, wrapped key or response body that holds one appears in a log line or an error; the credential files are refused when readable by group or others ([04](04-security.md#kek-in-vault-or-openbao-transit), slice 8.8) |
| `TestKMS_CredentialsNeverLoggedInAuditAndStatus` | The same failures of Transit leave no token, role ID, secret ID or wrapped key in a metric label, an audit entry or the output of `rpmgr kek status` (slice 8.9) |
| `TestCA_OfflineRootNeverStored` | After the root is exported with `RootExportPlan.Apply`, its private key is in no `ca_keys` column, no error text, and not in the raw SQLite file, its write-ahead log or a new backup; `key_enc` is null, the controller loads and issues without it, a second export, a failing, truncated, tampered or foreign read-back and signing with the offline root are refused, and a wrong passphrase opens nothing and says only that the file does not open ([04](04-security.md#offline-root-ca), slice 8.10) |
| `TestCA_OfflineRootCeremony` | The ceremony of `rpmgr ca offline-root`: after the KEK rotation that destroys the old KEK, the key is nowhere in the clear, and nothing in the **raw database file, its write-ahead log and a new backup** opens with the current KEK; what remains of the old sealed key is sealed under the destroyed KEK. Before the rotation `ca status` warns, and still does after a restore. A restore of an older archive that holds the key sets `key_enc` to null again, also when only the archive's own log holds the marker. An existing output file is refused; a generated passphrase is not stored and a weak supplied one is refused. The file is read again from disk, so one damaged after it was written fails the ceremony. The audit entry `ca.root_offline` and the durable marker `root_offline` are written, on success, in the transaction that nulls `key_enc`; on a failure inside the transaction before the marker the file is removed and nothing is recorded, and after the marker is logged the file is kept, the generated passphrase is returned and `ca status` warns ([04](04-security.md#offline-root-ca), slice 8.11) |
| `TestCA_ImportedIntermediateMustChainAndConstrain` | `rpmgr ca import-intermediate` refuses a certificate signed by another root, for another key, with no name constraints or non-critical ones, with constraints broader or narrower than the trust domain, a path length above 0, not a CA, expired, outliving the root, or one under which a probe leaf in another domain verifies, and a cross-certificate whose Subject or SubjectKeyId differs from the new root's by one byte, and changes nothing then ([04](04-security.md#offline-root-ca), slice 8.10) |
| `TestCA_RotationChainsVerifyWithOldRootOnly` | After issuing moves to the new root, an agent that holds only the old root verifies the controller's chain and a peer's chain (`leaf ← Y ← R1`, never `leaf ← I2 ← X ← R1`, which Go refuses for path length), with Go's chain verification and the real path-length constraint of the root; an agent that holds only the new root verifies `leaf ← I2 ← R2`; after the old root is dropped the old-only agent is refused ([04](04-security.md#root-rotation), slice 8.14) |
| `TestAgent_SnapshotRootNeedsCrossSign` | A root offered in a snapshot, in `Welcome` or in an `Enroll` response is kept only with a cross-certificate that a trusted root signed for the same public key; one without it, with another public key, from another trust domain, expired or signed by an untrusted key is ignored and never rejects the snapshot; a crash while `roots.pem` is written leaves the old file or the new one ([04](04-security.md#root-rotation), slice 8.13) |
| `TestCA_CompromisedRootRefusedEverywhere` | After `rpmgr ca new-root --compromised`, a certificate under the old chain is refused by the controller on control sessions and `Reauth` (a real agent that holds the old identity gets no session), by a gateway that holds the new root for a connector's old certificate, by a connector for a gateway's old one, and by the controller-to-controller configuration for a peer's old node certificate; a certificate of the new root is accepted at each; the trust bundle holds the new root alone; enrollment with the old pin fails and uses no token; every unexpired certificate is revoked as `ca_compromised`; the tokens, one per connector and gateway in a file of mode 0600 that no log, audit entry, revocation-log entry or database row holds, are single-use and enroll each agent again under its old identity. A restore of a backup from before it is refused and changes nothing, and a failure at any stage of the command leaves the database as it was, no tokens file, and a marker only from the append on. A checkpoint under the replaced root counts only below the seq of the audit entry that records the replacement in its chain ([04](04-security.md#root-compromise), slice 8.15) |
| `TestRevlogS3_NoOverwriteNoGap` | Two shippers racing on an S3-compatible sink leave no gap, no duplicate and no overwritten object, and a 412 is the lost race, not an error (the test counts the 412 answers); a store that does not refuse a second create with `If-None-Match: *` is never written to; 503, a timeout and a 403 raise the alert and lose no entry. That the controller refuses to start on such a store is `TestOpenRevocationSink_RefusesStoreWithoutConditionalCreate`; a forged sink entry that claims another's hash is `TestSinkForgedEntryClaimsHash` ([04](04-security.md#revocation-log), slice 9.1, VB-24) |
| `TestHA_LostLeaseCommitsNothing` | A replica whose lease expired or moved commits nothing of the work it started under it, also when its clock is wrong by 5 s in either direction and when it was paused past the expiry; the holder never finds its deadline later than the row's, and a lease taken between the check and the commit fails the commit ([10](10-operations.md#high-availability), slice 9.2) |
| `TestHA_RevocationOnOtherReplicaEnforced` | A revocation committed through one replica is enforced on the other within the interval of the 1 s check also when the notification is lost, and at once when it is delivered; an agent's session on the other replica ends and its certificate is refused there ([10](10-operations.md#high-availability), slice 9.3) |
| `TestHA_PeerRequiresControllerIdentity` | The controller-to-controller listener refuses a connector's or gateway's certificate, a certificate of another trust domain, one of a revoked node, one of a node that is not in `controller_nodes`, and no certificate, on new and resumed handshakes, and the caller refuses a peer that is not the node the registry names ([04](04-security.md#trust-domain-and-identities), slice 9.4) |
| `TestHA_SecondReplicaRefusesWithoutSink` | A second controller refuses to start without a revocation-log sink, and a controller without `listen.internal` is refused while another runs; with a sink both replicas run, and a replica that loses the sink keeps enforcing ([04](04-security.md#revocation-log), slice 9.5) |

## Continuous integration

```mermaid
flowchart LR
  L[Lint<br/>golangci-lint · buf lint · buf breaking · eslint · tsc] --> U[Unit + property<br/>go test -race · frontend unit]
  U --> F[Fuzz smoke]
  U --> D[Store tests<br/>SQLite + PostgreSQL]
  D --> I[Integration in-process]
  I --> E[E2E subset · Playwright subset]
  E --> B[Build<br/>reproducibility check · SBOM]
  B --> S[Sign + publish<br/>release tags only]
  N[Nightly: full e2e matrix · chaos · long fuzz · govulncheck] -.-> B
```

CI runs on **GitHub Actions**, on GitHub-hosted runners. Benchmarks are not part of CI; they run on
the reference testbed ([Benchmarks](#benchmarks)).

- **Protobuf**: `buf lint` and `buf breaking` against the default branch; a breaking change to
  `rpmgr.v1` or `rpmgr.agent.v1` fails CI unless it comes with a new package or ALPN version
  ([03](03-connections.md#versioning-and-capabilities)). Before v1.0.0, a PR labelled `breaking`
  with `!` in its title may pass ([D56](14-open-decisions.md#engineering)).
- **Go**: `go vet`, `go test -race` for all packages; `CGO_ENABLED=0` builds for every release
  platform. Windows and macOS connector builds are compiled from Phase 1 on (build only); their
  end-to-end tests start in Phase 2, when those platforms ship
  ([05](05-features.md#platform-support)).
- **Migrations** on both dialects, as described in [Database tests](#database-tests).
- **End to end**: job `e2e` runs the per-PR subset of the container tests in `test/e2e`
  (`check-e2e.sh`): tcp routes on each transport policy through two gateways over IPv4 and IPv6,
  changes and removal with open connections, a gateway's drain and SIGKILL, the controller down,
  and the deny-list across a gateway restart.
- **Reproducibility**: the release build runs twice in separate environments, on an x86-64 and an
  arm64 runner, on every release tag and every night, and the artifacts' SHA-256 must match.
- **Supply chain**: SBOM generation, SLSA provenance and the signing of the release manifest
  happen only on release tags, with the signing keys outside CI
  ([04](04-security.md#supply-chain-and-updates)).
- **Docs**: link check and Mermaid rendering for `docs/`, so design documents stay valid as they
  evolve.
- **Repository rules** ([CONTRIBUTING](../CONTRIBUTING.md)): the PR title and the header of every
  commit in the PR are valid Conventional Commit headers of at most 72 characters, and no fix-up
  commit is left; the branch name matches the allowed patterns, and a PR from a `tmp/` branch fails;
  a PR changes `CHANGELOG.md` or carries the `no-changelog` label
  ([RELEASING](../RELEASING.md#changelog)); a PR with 400–800 lines of production code gets a
  warning, and one above 800 fails unless it is labelled `mechanical`
  ([D53](14-open-decisions.md#project-and-process)); every commit carries a DCO `Signed-off-by:`
  line of its author (commits of the dependency bot are exempt); every source file starts with an
  `SPDX-License-Identifier: Apache-2.0` header; on release tags, the tag matches the release pattern
  and the changelog has a section for it. The dependency bot groups its updates per ecosystem under
  the prefix `build(deps)` (`ci(deps)` for actions)
  ([D55](14-open-decisions.md#project-and-process)); its commits and titles may start their
  subject with a capital letter and be longer than 72 characters
  ([D65](14-open-decisions.md#project-and-process)).
- **Gate**: nothing merges to `main` unless all per-PR stages pass; nightly failures open an issue
  automatically.
- **Until v1.0.0** a pull request runs only the stages its changes need, and the nightly run runs
  every stage in full ([D64](14-open-decisions.md#project-and-process)):
  - documents only: `lint`, `docs` and `secrets`;
  - the web app: also the web stage;
  - anything else: every stage, with PostgreSQL 19 only (the newest supported major,
    [D174](14-open-decisions.md#engineering)) and the cross-platform builds vetted, not
    built.

  The tests of the checks run only when a PR changes something besides documents and sources. A
  push to `main` runs `lint`, `docs` and `secrets`.
- **Speed.** The job `go` runs the race tests as four parallel shards (`go (1/4)` … `go (4/4)`)
  and `store` as four (`store (1/4)` … `store (4/4)`); `check-go.sh` and `check-store.sh` split
  the test packages deterministically (`GO_TEST_SHARD=<i>/<n>`). `internal/controller` and
  `internal/apisvc`, the slowest packages, are each split by name into two halves (every second
  test of the sorted list, subtests with their parent), one half to each shard in `go`, and the
  script checks that the halves together hold every test; the other packages share the shards
  round-robin. `check-test-arch.sh` splits both packages the same way and deals them out in
  the same shards (`GO_TEST_SHARD`): `go-arm64` runs as four shards, the nightly `riscv64` as four,
  because each package used nearly the whole limit of 20 minutes per `go test` run with the race
  detector on arm64, and the parts one after the other took 43 minutes. The checks
  that are not tests (formatting, `go.mod`, vet, the banned settings) run in their own job,
  `go (checks)` (`GO_CHECKS=only`), in parallel; the shards set `GO_CHECKS=skip`. Each shard fails
  on its own failures. None of these jobs is a required check, so the names changed nothing in
  the `main` ruleset. In pull requests and merge groups go test reuses cached results
  (`GO_TEST_CACHE=1`, no `-count=1`), and the build cache and the test results are kept between
  runs. The tests read only files and environment variables inside the module, which the go
  command tracks, so a cached pass equals a new one; everything outside the module is covered by
  the nightly run, which caches no results, as does a push to `main`. The nightly run also fills
  the cache that pull requests start from. The aim is no Go job above about 8 minutes on a typical
  pull request.
- **Merge queue.** `ci` and `pr-rules` also run on `merge_group`, so the required checks `lint`,
  `docs`, `secrets` and `pr-rules` report on the commit of a queue group. A group runs the stages
  its changes need, from the group's base and head commits (`changed-areas.sh`). `pr-rules` checks
  nothing in the queue, because a group's commit is not a pull request; its rules were checked
  when the pull request entered. In the proto job the breaking-change override is read from the
  last pull request of the group.

**Implemented so far.** CI covers the repository itself and, from Phase 1 on, the Go code. Each
check is a script in `.github/scripts/` that runs the same way on a developer machine (the
Docker-based ones need Docker), and `test-checks.sh` tests the checks with valid and invalid input.

| Workflow and job | Checks | Script |
|---|---|---|
| `pr-rules` / `pr-rules` | PR title, branch names, commit headers, DCO sign-off, changelog or `no-changelog` (labels read when the check runs); size of the change in production code, with a warning from 400 lines and a failure above 800 unless labelled `mechanical` (D53); re-runs when the title or labels change, and no run is cancelled, so the newest run never blocks a merge as cancelled | `check-pr-title.sh`, `check-branch-name.sh`, `check-commits.sh`, `check-dco.sh`, `check-changelog.sh`, `check-size.sh` |
| `ci` / `changes` | Which stages a PR needs, from the files it changes (D64): `go` for anything but documents and the web app, `web` for anything but documents, `checks` for anything but documents and sources, `ops` for the systemd units, the install script, the release format and the command line, `md` for Markdown; everything in full runs, nothing optional on `main` | `changed-areas.sh` |
| `ci` / `lint` | SPDX headers; actionlint (with shellcheck) and actions pinned by commit SHA; every named security regression test below registered as pending, done or a later phase, and the code agreeing with it (D61); tests of the checks, when `checks` is set | `check-spdx.sh`, `check-workflows.sh`, `check-security-tests.sh` with `security-tests.txt`, `test-checks.sh` |
| `ci` / `docs` | Relative links and heading anchors in all Markdown files (lychee, offline); every Mermaid diagram renders (mermaid-cli), when Markdown changed | `check-links.sh`, `check-mermaid.sh` |
| `ci` / `secrets` | gitleaks over the full history, with the rules in `.gitleaks.toml` | `check-secrets.sh` |
| `ci` / `go` | gofmt, a tidy `go.mod`, `go vet`, the banned TLS and QUIC settings (`InsecureSkipVerify`, `VerifyPeerCertificate`, `Renegotiation`, 0-RTT; also as composite-literal keys, which forbidigo does not see), `go test -race`. Job `fuzz`: a 10 s run of every fuzz target. Job `go-lint`: golangci-lint with gosec, errorlint, bodyclose, depguard (`math/rand` and `math/rand/v2` in `internal/{authz,pki,secret,token,tunnel}`) and forbidigo (`secret.Value.Reveal` outside its allow-list, `privacy.DecisionContext` outside `internal/store`) ; govulncheck on the code paths rpmgr calls | `check-go.sh` (with `tools/bannedapi`), `check-fuzz.sh`, `check-golangci.sh`, `.golangci.yml`, `check-govulncheck.sh` |
| `ci` / `proto` | `buf lint` (STANDARD); `buf breaking` (FILE) against `main`, passed only by a PR labelled `breaking` with `!` in its title before v1.0.0 (D56); the code in `gen/` regenerated and compared. buf runs at a pinned version through the go command, the generators are tool dependencies in `go.mod` | `check-buf.sh`, `buf.yaml`, `buf.gen.yaml` |
| `ci` / `store` | The database tests on PostgreSQL 19, and 15 too in full runs (service containers; the oldest and the newest supported major, [D174](14-open-decisions.md#engineering), VB-29), the job `go` running them on SQLite, which are the store's own tests and those of every package that uses `storetest`: tenancy scoping, the embedded migrations from an empty database, regenerating them from the Ent schema yields nothing new, the live schema equals the Ent schema, edited or unlisted migration files refused, failing files rolled back; `atlas migrate lint` (community CLI, image by digest) on both dialects | `check-store.sh`, `check-atlas-lint.sh` |
| `ci` / `build (linux)`, `build (windows and macos)` | `go vet` of every package, tests included, with `CGO_ENABLED=0` for linux/{amd64,arm64,armv7,riscv64}, windows/amd64 and darwin/{amd64,arm64}; vet type-checks what a build compiles, so only link errors wait for full runs, which also `go build` | `check-build.sh` |
| `ci` / `ops` | When `ops` is set: the units of `rpmgr systemd-unit` verified with `systemd-analyze verify` on Debian 13 and Ubuntu 22.04, the controllers' with a revocation-log sink, and the controller's `/install.sh` run in a container of each supported distribution, under a stub `systemctl`, from a test release (images by digest, through `mirror.gcr.io`), whose stub binary hands `rpmgr updater` to a real build, so that the updater's record, state and units are the real ones; the script run on a host that v0.1.0 set up, which must turn its single role into a list, raise its state and never lower a newer one (`TestInstall_UpdaterState`); the script run again on Debian 13 under a stub `sysctl`, which must keep the UDP buffers and BBR in `60-rpmgr.conf` and never lower a larger buffer (`TestInstall_Again`); the command the controller shows, run by a user with `sudo` in a terminal who types the token at the prompt, under classic sudo (Debian 13) and sudo-rs (Ubuntu 26.04), which must end with the token received (`TestInstall_TypedToken`); the global install script likewise against a fake of GitHub, with curl and with wget, including a changed binary or manifest, an architecture without a build and no OpenSSL 3; and the root updater on a real systemd host in a container, with `/var` on a tmpfs: an install across filesystems, the service user's permissions, a replayed old manifest and a hostile staging directory (`TestOTA`, `test/ota`); and the upgrade of a lone gateway and an all-in-one under load with the socket hand-off, from the previous commit's build, in containers (`TestHandoff`, `test/handoff`) | `check-units.sh`, `check-install.sh`, `check-ota.sh`, `check-handoff.sh` |
| `ci` / `web` | When `web` is set, the web UI with the Node version of `web/.nvmrc`: `npm ci` from the lockfile without install scripts; `npm audit`, failing on any advisory of a dependency that reaches the browser and on high or critical ones of the build and test tools; ESLint with the bans of [09](09-web-ui.md#frontend-architecture); the TypeScript type check; the Vitest unit tests; the Vite build, failing on any warning; the Go tests of `internal/webui` on that build, which check its page against the CSP. Then the browser tests: the Playwright flows of `web/e2e` in the Playwright image, against an all-in-one that `test/webe2e` runs with that build; every page they visit is checked with axe, and a CSP violation or anything in browser storage fails them | `check-web.sh`, `check-web-e2e.sh` |
| `ci` / `go-arm64` | Every test natively on a GitHub-hosted arm64 runner (four shards; `internal/controller` and `internal/apisvc` as two parts each), and again for armv7 on the same host; with the race detector and without cached results in full runs only, because the amd64 shards cover data races and this job checks what depends on the architecture | `check-test-arch.sh` |
| `nightly` / `ci`, `govulncheck`, `fuzz`, `riscv64`, `real-clients`, `objstore` | every `ci` stage in full; govulncheck against the latest vulnerability database; every fuzz target for 10 minutes; every test for riscv64 under QEMU user-mode emulation, as four shards, with 30 minutes per package instead of 10; Go, curl, headless Chromium and Firefox (images by digest) against the gateway's port 443 router, each reaching two http routes, a TLS-passthrough route and the controller's UI name, and no page for an unknown name; the object store client against SILO, the maintained fork of MinIO (image by digest, `test/objstore`): racing conditional creates with exactly one winner, a listing over pages, an Object Lock refusal of a delete and of a lock in a bucket without it, a wrong key. A failure opens the issue "Nightly run failed", or comments on the open one. Also started by hand | `check-govulncheck.sh`, `check-fuzz.sh`, `check-test-arch.sh`, `check-real-clients.sh`, `check-objstore.sh` |
| `scorecard` / `analysis` | OpenSSF Scorecard, weekly and on every push to `main`; results in the code-scanning alerts and the public Scorecard API | — |
| `bench` / `bench` | The benchmark suite on an x86-64 and an arm64 runner, started by hand with a profile ([Benchmarks](#benchmarks), D49); the measurements and the summary as artifacts, the summary also in the job summary | `run-bench.sh` |
| `images` / `test`, `publish` | The OCI image of [10](10-operations.md#install), from release artifacts on distroless static (image by digest): on every released platform, under QEMU emulation, the binary runs as the nonroot user without a shell and every role starts and looks for its boot file; on x86-64 an all-in-one is initialised and run as the nonroot user and answers on the ports 80 and 443 that Docker publishes. On a pull request that changes the image, with binaries built from it; when a release is published, with its artifacts, which are then pushed as one multi-arch image with the tags of [RELEASING](../RELEASING.md#release-process), signed keylessly with cosign and attested | `check-images.sh`, `image-tags.sh`, `release-images.sh` |
| `release` / `tag`, `build`, `reproducible`, `publish` | On a release tag: the tag matches the release pattern and the changelog has its dated section, or for a pre-release a non-empty `Unreleased` section; two builds on an x86-64 and an arm64 runner, with the web UI from its lockfile and `CGO_ENABLED=0`, `-trimpath`, no build tags, no VCS stamp and the pinned toolchain, whose artifacts must be equal byte for byte; artifacts that are builds of `cmd/rpmgr` without the `rpmgrtest` tag and carry the release root keys, whose IDs and fingerprints the job prints; an SPDX JSON SBOM (syft, image by digest), SLSA provenance as GitHub artifact attestations of the artifacts, the SBOM and `SHA256SUMS`, their keyless signatures (D72); a draft release with the unsigned manifest (`tools/releasemanifest`), which the signer signs offline ([RELEASING](../RELEASING.md#release-process)). Every night the two builds and their comparison alone; a failure opens the nightly-failure issue | `check-release-tag.sh`, `build-release.sh`, `check-release-artifacts.sh`, `check-reproducible.sh`, `release-sbom.sh` |

The jobs `pr-rules`, `lint`, `docs` and `secrets` are required status checks of the `main` ruleset;
the maintainer adds the others once their PRs are merged (verified 2026-10-09: none is yet). A job
skipped because a PR does not need it counts as passed. Tool images are pinned by digest in the
scripts and actions by commit SHA; Dependabot updates the actions and the web UI's npm packages.
Images from Docker Hub are pulled through `mirror.gcr.io`, a public Docker Hub mirror that serves
the same digests: GitHub-hosted runners share Docker Hub's limit for anonymous pulls, which stopped
CI on 2026-10-09. The race detector needs cgo for its runtime; release builds stay
`CGO_ENABLED=0`.
