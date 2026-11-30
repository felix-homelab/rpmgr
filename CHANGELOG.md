# Changelog

All notable changes for people who run rpmgr or use its API are recorded in this file. The format
follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), versions follow
[Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html), and the rules for entries are in
[RELEASING.md](RELEASING.md#changelog).

Changes to the design documents are not recorded here: see the git history and the
[ADRs](docs/adr/).

## [Unreleased]

**Upgrade notes** ([Upgrades](docs/guide/install/upgrades.md)):

- A SQLite database whose path is a symbolic link is now locked under the name of the file it points
  to (`<file>.lock`), not under the link's. A controller of an earlier release that is still
  running locks the old name, so stop it before you upgrade or run `rpmgr restore`, `rpmgr migrate`
  or `rpmgr migrate-db` against such a database.
- After the first start of this release, secrets are written in a new format that an older release
  cannot read. Take a backup of the database and the KEK before you upgrade; without it there is no
  way back to the older release.
- A page-token or gateway-page-preview link issued before the upgrade stops working once, as an
  expired one does; the client starts its list again.
- The revocation-log sink directory names new entries with 20 digits (`00000000000000000004`).
  Files of earlier releases (`1`, `2`, ...) are read as they are and never renamed. An earlier
  release cannot read a padded name, so upgrade every controller replica promptly and do not
  downgrade after the first new entry.

### Added

- A controller can run on PostgreSQL: `database.driver: postgres` in the controller's boot file,
  with `dsn` and, for the password, `password_file` or `password_credential` (never in the DSN)
  ([Boot files](docs/guide/reference/boot-files.md#postgresql)). Fill an empty database with
  `rpmgr controller init`, or move a SQLite controller with `rpmgr migrate-db`
  ([Topologies](docs/guide/install/topologies.md#a-controller-on-postgresql)). One controller runs
  on a database: a second one is refused by the database's controller lock, and a controller that
  loses the lock stops. The controller does not start when the server does not answer in time. The
  Settings page shows the driver, the server and the password's source, never the password. A
  controller that loses the lock stops writing at once and exits. The node ID and the revocation
  log stay in `/var/lib/rpmgr` on the controller host; the controller and the commands that use
  them refuse a host without them (`rpmgr controller adopt-state --old-host-lost` makes them on
  purpose, and the database then refuses the old host). The controller that takes the database's lock ends the sessions of the one before
  it, and every write transaction checks a fence epoch on the server, so a stale transaction cannot
  commit late, whether it ran in a transaction or as a single statement. For now
  `rpmgr migrate` and `rpmgr kek rotate` refuse a PostgreSQL controller, and an all-in-one stays on
  SQLite. (#689)
- `rpmgr backup` and `rpmgr restore` work on a controller on PostgreSQL. The backup copies the
  database inside one snapshot transaction into the same archive as on SQLite and runs only on the
  controller host. The restore fills an empty PostgreSQL database from an archive of either engine,
  takes the controller lock and ends the sessions of an earlier controller first, and makes the
  host it runs on the controller host: the host of the backup is refused afterwards until
  `rpmgr controller adopt-state --old-host-lost` is run there
  ([Backup and restore](docs/guide/operations/backup-and-restore.md#into-postgresql)). (#688)
- The controller can keep its key-encryption key in a key of Vault or OpenBao Transit:
  `kek.source: kms` with the new `kek.kms` section in the boot file
  ([Boot files](docs/guide/reference/boot-files.md#controller)). The controller reads the key at
  start and does not start when Transit cannot be reached, the key is missing, of another type or
  not derived, or the credential is refused; `/readyz` and the new `rpmgr_kms_up` and
  `rpmgr_kms_requests_total` metrics report Transit. `rpmgr kek rotate` re-wraps every value to the
  latest version of a Transit key after you rotated it there, and `rpmgr kek rotate
  --previous-config <boot file>` moves the KEK between a file or credential and Transit, in either
  direction ([Rotate the KEK](docs/10-operations.md#rotate-the-kek)).
- The revocation log can be shipped to an S3-compatible bucket instead of a directory:
  `revocation_log.sink: s3://<bucket>/<prefix>` with the new `revocation_log.s3` section
  (`endpoint`, `region` and `credentials_file`) in the boot file
  ([Backup and restore](docs/guide/operations/backup-and-restore.md#an-s3-compatible-sink)). Every
  entry is created only when its key is free (`If-None-Match: *`), so replicas leave no gap, and at
  start the controller writes a probe object twice and refuses to start on a store that does not
  refuse the second write. `rpmgr restore --revocation-log s3://<bucket>/<prefix>` reads such a
  sink. The prefix is required, and `revocation_log.s3.lock_days` writes each entry with Object
  Lock, so that an entry cannot be removed and a rewrite stays recoverable as an earlier version.
  The credentials file holds `access_key_id` and `secret_access_key`, mode 0600 or 0400, and its
  content is in no log or error. (#701)
- `rpmgr restore` from an S3 sink written with `revocation_log.s3.lock_days` now reads the first
  version of each entry, not the current one, and puts every entry whose current version differs
  from it (an overwrite, or a delete marker on top) into the restore review. The credentials need
  `s3:ListBucketVersions` and `s3:GetObjectVersion` for it
  ([Backup and restore](docs/guide/operations/backup-and-restore.md#an-s3-compatible-sink)).
  (#1239)
- The root CA's key can leave the controller. `rpmgr ca offline-root --out <file>` moves it into a
  file that a passphrase protects and removes it from the database; `rpmgr ca sign-intermediate`
  signs the next issuing intermediate on the offline host, and `rpmgr ca import-intermediate`
  imports it. `rpmgr ca rotate-intermediate --csr-out <file>` asks the offline root for that
  signature, and without `--csr-out` it, and Settings → PKI, refuse to rotate while the root is
  offline. `rpmgr ca status` shows whether the root is offline and warns until the KEK is rotated,
  and a restore of an older backup takes the key out again. (#694)
- The root can be rotated without enrolling anything again. `rpmgr ca new-root` makes a new root
  and a first intermediate under it, has the old root vouch for both with cross-certificates, and
  moves issuing to the new root; with an offline old root, `--csr-out` writes the two requests that
  `rpmgr ca sign-intermediate --kind cross-root` and `ca sign-intermediate` sign on the offline
  host, and `ca import-intermediate` takes both. Agents that are online learn the new root from
  their snapshots, agents that know only the old root keep verifying, and gateways and the
  controller accept both roots with no restart. `rpmgr ca status` shows the roots, the agents that
  do not hold the new root and the date the old one can be dropped; `rpmgr ca drop-root` drops it
  after the overlap, as the controller does by itself unless an enabled agent still lacks the new
  root, and an agent drops a root only on a snapshot newer than the one it runs
  ([Rotate the root](docs/guide/operations/pki.md#rotate-the-root)). (#697)
- A root that leaked can be replaced. `rpmgr ca new-root --compromised --tokens-out <file>` makes a
  new root in the same trust domain, ends every key of the old one, revokes every certificate and
  writes one single-use re-enrollment token per connector and gateway to the file, which only you
  can read and which never holds a token that is not valid. Every agent has to enroll again with
  the new pin and its token, gateways first (`rpmgr enroll ... --replace`), and keeps its identity
  and routes; until then it cannot connect, and `rpmgr ca status` names the ones that have not.
  A restore refuses a backup from before the replacement, and audit checkpoints signed under the
  old root count only below the entry that records the replacement, an export made after it
  verifies with the new pin, and `ca status` and Settings → PKI show the ended keys as compromised
  ([The root, if it leaked](docs/guide/operations/pki.md#the-root-if-it-leaked)). (#698)
- Settings → PKI and `rpmgr ca status` alert when the next intermediate waits for the offline root's
  signature, in time before the active one expires, and when the signed one is not valid now. With
  the root offline, the page says so and leaves out the rotation button. (#694)
- The Settings page shows the Instance Admin the controller's boot settings, read-only: the
  database driver (for PostgreSQL its server, database, user and TLS mode), the kind of KEK
  source, the listen addresses and the revocation-log sink. The API method `GetBootSettings`
  returns them to the Instance Admin only; no secret, DSN or path of a secret file is ever
  returned.

### Changed

- `rpmgr restore` refuses a backup taken before the root changed: before issuing moved to a new
  root, or before the old root was dropped. The
  revocation log records each change as a marker, and the restore says which root and what
  happened, and changes nothing; restore a later backup
  ([Backup and restore](docs/guide/operations/backup-and-restore.md#the-revocation-log-sink)). (#698)
- The keys that authenticate the API's page tokens and the previews of gateway pages are random and
  stored encrypted in the database instead of derived from the KEK, so every controller replica
  reads the same ones. Secrets are stored in a new envelope format (version 2); values of the older
  format stay readable and are rewritten when they are saved or when `rpmgr kek rotate` runs.

### Fixed

- A webhook endpoint is no longer counted as failing, or disabled after three days, while the key
  service that holds the KEK (Vault or OpenBao Transit) is unreachable: the delivery waits and is
  tried again at the next pass, within the 24 hours in which an event is delivered; one that is
  still waiting after that is dropped. Storing a secret, rotating a webhook secret and rotating the
  CA's keys no longer hold the database's write lock while they wait for the key service.
- A controller that stops no longer logs an `ACME job` warning, `context canceled`. The job read
  the database under the controller's system context, which ends a moment before the job's own, so
  a pass that began in that gap failed as if it were an error. It now reads under the job's
  context, so the stop ends it as a shutdown.
- An object written with Object Lock, by the audit log's object-storage sink or the revocation
  log's S3 sink, now carries a SHA-256 checksum, which some S3-compatible stores require for a
  locked write. (#701)

### Security

- `rpmgr backup` stages its copy of the database in a private temporary directory, no longer in
  the controller's state directory, and removes only the files it created. Run as root, as the
  guide shows, an earlier release let the account that owns the state directory make the backup
  create and remove a file named `controller.db` in another directory. Severity low; affects
  0.1.0 to 0.4.1. On those releases, run the backup as the service user (`sudo -u rpmgr rpmgr
  backup …`). (#688)

## [0.4.1] - 2026-11-23

**Upgrade notes** ([Upgrades](docs/guide/install/upgrades.md)):

- A connector of 0.3.0 or 0.4.0 updates to this release over the air; the update cuts the
  connections its old process still carries, once.

### Fixed

- A standalone connector hands over to a new release again. Its new process failed on its admin
  listener, `bind: address already in use`, because the old process held the address and handed
  nothing over, so every over-the-air update of a connector of 0.3.0 or 0.4.0 rolled back. The
  connector now hands its admin listener over, as a gateway does. A connector of 0.3.0 or 0.4.0
  still hands none over: when it updates to this release, the new process asks it to end its
  drain, which cuts its open streams once, and binds the address when the old process lets go.
  (#1187)

## [0.4.0] - 2026-11-20

**Upgrade notes** ([Upgrades](docs/guide/install/upgrades.md)):

- A route with the Cloudflare proxy switched on is sent only to gateways of v0.4.0 or later.
  Upgrade the gateways of its group before you switch the proxy on.
- A domain claim nested under, or containing, a verified domain of another organisation now waits
  for the Instance Admin's approval when its proof succeeds. The upgrade does not change claims
  that are already verified.

### Added

- `rpmgr migrate-db` copies a stopped controller's database into an empty one, from SQLite to
  PostgreSQL or back, with the secrets still sealed and the database epoch kept. It retires the
  source, which no controller then starts on, unless you pass `--no-retire`
  ([guide](docs/guide/operations/sqlite-and-postgresql.md)). (#687)

- The zone page now changes the zone's settings: whether it publishes route hostnames, allows
  proxied names and wildcards, and its delete threshold. Before, that took `rpmgr update zone` or
  the API. (#1156)
- A rollout warns before it offers a release that a host's local policy refuses. Connectors and
  gateways tell the controller the `auto_update` and `update_channel` of their policy file, again
  when it changes. The start dialog and `rpmgr create rollout` (also `--preview`) say how many
  agents will be skipped, with their names, the reason and the command to run on the host, and
  those agents are marked skipped at once and not offered the release. Agents of older releases
  are offered it as before, and the host still decides. The connector page and the gateway list
  show the channel and auto-update setting. A rollout whose canary stage, or an easy rollout whose
  whole queue, the hosts' policies would skip is refused (`FIRST_STAGE_REFUSED_BY_HOSTS`), and its
  start dialog does not let it start. (#1136)
- After a restore, the plan of a held DNS zone lists the adopted records that changed at the
  provider since the backup, so they can be released before the first pass puts them back. (#1113)
- DNS automation with Cloudflare. An Owner or Admin connects a Cloudflare account with a scoped
  API token (`rpmgr connect dns-provider`, or **DNS** in the web UI), which is checked at
  Cloudflare, kept encrypted and shown nowhere again, and imports its zones
  (`rpmgr import zone`). An imported zone is held: rpmgr writes nothing until the first plan is
  read and approved by its hash (`rpmgr plan zone`, `rpmgr approve zone`, with a step-up). From
  then on every hostname of an HTTP or TLS-passthrough route in the zone gets a record that points
  at its gateway group's DNS target, and loses it with the route; DNS names
  (`rpmgr create dns-name`) do the same for names and wildcards without a route. rpmgr changes only
  records it created or that you adopted, never the controller's or a gateway's names, holds a
  zone again after a restore or a pass that would delete many records, keeps published records
  while Cloudflare is unreachable, and shares Cloudflare's request budget between its passes and
  DNS-01. A route's page shows its names' DNS status and records. The **DNS** entry in the sidebar
  opens the providers and zones, and a link on the page the DNS names. Alerts for a name in
  conflict, a held zone, a provider that does not answer, a record that drifted and a token that
  is invalid or about to expire, and the metrics `rpmgr_dns_names`, `rpmgr_dns_records`,
  `rpmgr_dns_sync_runs_total`, `rpmgr_dns_provider_requests_total`,
  `rpmgr_dns_provider_token_expiry_timestamp_seconds`, `rpmgr_dns_rate_budget_used` and
  `rpmgr_dns_rate_blocked_seconds`, come with it. It joins the earlier steps: ACME certificates by
  DNS-01 for names in a managed zone (#680), nested domain claims held for approval (#681) and the
  Cloudflare proxy switch of HTTP routes with the daily refresh of Cloudflare's address list
  (#1096). A new guide page, [DNS automation](docs/guide/dns.md), shows how. (#678)
- ACME certificates for hostnames in a managed DNS zone are issued by DNS-01: the controller writes
  the CA's challenge as a TXT record through the zone's provider, marks it, and deletes it after
  the order, never touching a record that someone else put at the same name. A zone on hold still
  serves certificates, a disabled one does not, and a zone of another org is never used. A route in
  ACME mode may now have a wildcard hostname when it lies in a managed zone of the route's org;
  elsewhere it is still refused with `WILDCARD_NEEDS_CERTIFICATE`. The challenge's requests take at
  most half of the provider's request budget, and a retry waits until a provider's block ends. The
  controller's own certificate keeps HTTP-01 and TLS-ALPN-01. (#680)
- The Audit sinks page can make and edit object-storage (S3) sinks, with a write-only secret access
  key, and shows the result of a sink's last verification with a **Verify** button. (#1130)
- The route page shows each target's priority next to its weight, so the failover order is visible.
  (#1132)
- A domain claim that is nested under, or contains, a verified domain of another organisation
  (`app.example.com` against `example.com`) no longer becomes verified when its proof succeeds: it
  waits for approval, and no route, certificate or DNS record uses it. The Instance Admin approves
  it with `rpmgr approve domain <id>` or the API's `ApproveDomainClaim`, after a step-up; the
  claimant removes it to withdraw. Nested claims of one organisation are not held. (#681)
- An HTTP route has a **Cloudflare proxy** switch (`rpmgr create route --http --dns-proxied`, `rpmgr
  update route --dns-proxied=false`, `dnsProxied` in the API and in manifests). With it on, the
  gateway takes the client address for access policies, limits and the forwarding headers from
  `CF-Connecting-IP`, but only for a request whose connection comes from one of Cloudflare's
  published addresses; `X-Forwarded-For` and `Forwarded` from those addresses are ignored, and any
  other address is judged by its own, whatever header it sends. The switch is refused for routes
  that are not HTTP routes (`PROXY_NOT_ALLOWED`). The controller refreshes Cloudflare's address
  list once a day, with a list built into the binary until then, and can be told not to
  (`rpmgr update settings --instance --set cloudflare_ip_refresh=false`); an alert fires when the
  list is old while a route is proxied. A gateway that predates the switch is not sent a proxied
  route. (#1096)
- The web form and the command line of a chat webhook endpoint have the mention and the Discord
  options: **Mention**, **Mention when**, user name, avatar URL and thread name in the form, and
  `--mention`, `--mention-when`, `--discord-username`, `--discord-avatar-url` and `--thread-name`
  on `create webhook` and `update webhook`. **Preview the message** in the form shows the message
  the endpoint would post, for an alert firing and resolving and for a change, as the server makes
  it. (#1102)
- A Discord, Slack or Microsoft Teams webhook endpoint can mention a role, user group or user when
  an alert fires: set `mention` and `mention_when` (never, critical alerts or all alerts), through
  the API's fields of the same names. A Discord endpoint also takes a username, an avatar URL and a
  thread name, and a Discord alert's message is edited to green when the alert resolves, instead
  of a second message; Discord's rate-limit header is honoured. (#1102)
- A webhook endpoint has a format: `rpmgr`, as before, or `discord`, `slack` or `teams`, which posts
  each event as a message people read in the chat service, with the summary as the title, the
  event's type, organisation, actor, subject and time as fields, and an alert red when it fires
  and green when it resolves. Set it with `rpmgr create webhook --format slack --url-file <file>`
  or the API's `format` and `secretUrl`, or the **Format** of **New webhook…** in the web UI. The
  service's URL holds its token, so it is stored
  encrypted, can be entered but never read back, and is shown as its scheme and host only; such an
  endpoint has no signing secret and cannot be rotated. A `429` from the service delays the next
  attempt by what it asks, never less than the ordinary retry delay, and is no failure of the
  endpoint until the fifth attempt of an event. (#1060)
- A route shows the transport each of its targets is served over, always. The route's page has a
  Transport column in its targets, per gateway where the gateways differ, with the raced, fallback
  and pinned cases told apart and `unknown` where a gateway does not report it; the route's header
  and the list of routes sum it up, `rpmgr get route` has a TRANSPORT column, and the route's
  status in the API has `target_transports`. A gateway of an earlier release reports no
  transport, which shows as `unknown`
  ([03](docs/03-connections.md#transport-selection)). (#1075)

### Changed

- The messages of a Discord, Slack or Microsoft Teams webhook endpoint use what each service
  offers: a readable title such as "Agent gw-eu-1 is offline", the names of the organisation and
  the actor, severity colours (critical red, warning amber, info blue, resolved green, audit
  grey), how long an alert lasted, a footer with the instance and the rpmgr version, the time in
  the reader's time zone, and, when the controller's public URL is set, a link to the subject
  and an **Open in rpmgr** button. Discord posts an embed, Slack Block Kit blocks and Teams an
  Adaptive Card 1.5. No text of an event can mention anyone. (#1102)

### Fixed

- `rpmgr handoff` run again right after a hand-off ended, such as a retry after a failed one, now
  starts a new hand-off. The process could still count the last one as running for a moment and
  ignore the signal, and the command waited until its timeout. (#1167)
- Manifests (`rpmgr get … -o yaml`, the web UI's manifest view) write the keys of a spec and of the
  labels in the same order every time: the byte order of their text. Some keys, such as a label
  key with a long run of digits, came out in a different order from one export to the next. Keys
  with digits or capitals may now be ordered differently from earlier releases. (#1166)
- On an all-in-one, a route pinned to QUIC no longer shows its targets as "HTTP/2 (pinned on the
  route)". The built-in connector reaches the gateway in memory whatever the transport setting, and
  the route page, `rpmgr get route` and the API now say "In process (built-in connector)" with a
  note that the setting does not apply to it. `rpmgr diag transport` no longer warns of a small
  UDP receive buffer where the kernel allows what QUIC asks for: it asked for nothing before it
  read the buffer. (#1147)
- A `udp` or `tcp_udp` route no longer shows "the port is in use on the gateway" while the old
  process of a restart with hand-off still serves its port. (#1076)
- An audit export whose client stops reading is cut at the export's deadline, so it no longer holds
  its read snapshot until the connection times out. (#1126)
- A webhook audit sink whose receiver answers every delivery slowly no longer keeps the shipping to
  the other sinks waiting: its deliveries of one pass are bounded, and the rest follows in the next
  pass. (#1128)
- The update of the controller from the web UI no longer says "the root updater did not start"
  when the updater refused the release: the refusal and its reason (a pre-release on a host whose
  `update_channel` is `stable`, `auto_update` off, a bad `install.json`, manifest or signature)
  reach the page. The controller now reads the host's policy before it stages, refuses what the
  host would refuse with the command that fixes it, and disables **Update controller** with that
  reason; **Settings → Updates** shows the host's own channel and `auto_update` next to the
  instance's **Release channel**, which does not change them. If no status appears, the message
  names `journalctl -u rpmgr-update.service`. A refused update can be retried from the page:
  **Retry the update** stages the release again, which makes the root updater run again. (#1135)
- A rolled-back update records the last readiness answer of the role, not the end of the window,
  leaves the previous release running although the stop of the failed one timed out, and restores
  the database although the staging directory is a read-only mount. Each `systemctl show` of the
  updater has a time limit, so a stuck unit no longer hangs its readiness check. (#1138)
- After a restart with hand-off, an old all-in-one or gateway ends when it is told to stop, within
  the gateway drain, instead of at the end of the hand-off drain, and the new process ends an old
  one that outlives its drain. The built-in connector of an old all-in-one no longer redials its
  closed in-memory gateway. (#1138)
- A record with long content, such as a DKIM key, no longer stretches the record table and the
  plan of a zone: the content is cut to one line, its whole value shown on hover, and long names
  wrap (#1153).
- `/readyz` answers from the last background check, within milliseconds, instead of running the
  checks while the caller waits. A busy all-in-one no longer makes the updater of an older release
  see "nothing answers" during a hand-off and roll back; a check that is stuck for 10 s still makes
  the role not ready. A gateway or all-in-one that took over from a running process now keeps its
  systemd unit `reloading` until the old process stopped answering the admin listener, at most
  3 s, and every `/readyz` answer closes its connection; before, an updater that polled during
  that moment kept a connection to the old process, which answers "not ready", and rolled the
  update back (#1138).
- The zone's record list offers **Adopt** only on foreign records that rpmgr can adopt, those at a
  name that a route or DNS name of the organisation publishes and of a type it manages; the others
  show why not. A refused adoption, in the web UI and in `rpmgr adopt dns-record`, now names the
  record and says to create a route or DNS name for it first (#1137).
- A TXT claim that fails now says why. The check tells no record at `_rpmgr-challenge.<domain>`,
  other values there (shown, cut), a challenge the DNS job has not published yet in a managed
  zone, and a domain that is delegated to other nameservers than the ones the DNS provider
  assigned, which never serve what rpmgr publishes there; the last also warns on the zone page,
  in `rpmgr get zone` and in the plan before it is approved, and is checked again every hour.
  A claim in a managed zone is checked again as soon as the DNS job has published its TXT, and a
  challenge value in one pair of double quotes counts. (#1144)

### Security

- Gateway: built with Go 1.27.4, which fixes GO-2026-6859 (CVE-2026-97054) in `net/http`. On a
  route with a request body limit, an HTTP/1 request whose body passes the limit while the
  response headers are written could crash the gateway process. Severity medium; affects 0.1.0
  to 0.3.0. (#1168)

## [0.3.0] - 2026-11-04

**Upgrade notes** ([Upgrades](docs/guide/install/upgrades.md)):

- A host on v0.2.0 restarts plainly when you upgrade it; the restart without refusing connections
  applies from the next upgrade on.
- The controller or all-in-one is upgraded by hand once, to v0.3.0; after that it updates itself
  from Settings → Updates (SQLite only).
- A connector refuses a stream over a new bound of connections to one target address
  ([03](docs/03-connections.md#timeouts-keepalive-and-backoff)); a route whose target serves more
  concurrent connections sets a connection limit above it.
- The default idle timeout of `tcp` routes is shorter
  ([03](docs/03-connections.md#timeouts-keepalive-and-backoff)).

### Added

- A stalled `tcp` stream leaves evidence. At debug level the gateway logs a stream that has copied
  no byte in either direction for a while once, as `stream stalled`, with its route, target,
  connector and byte counts. `rpmgr diag transport` shows a round-trip time for the TCP transport
  too, not only for QUIC. The operations guide gains a runbook, "A tcp route accepts a connection
  but no data flows", that tells whether the bytes reached the gateway host. (#1053)

- A gateway host can hand its `ufw` to rpmgr, so that the ports of the port pools no longer need a
  manual `ufw allow`. It is off unless you switch it on per host, with `rpmgr setup --firewall ufw`
  (and `--firewall-max-range <from>-<to>`), the controller's install script with the same options,
  or the `firewall:` section of the boot file. A root helper, which the gateway cannot steer beyond
  one list of ports, opens the gateway's listeners and the pools' ranges inside the range you set,
  marks its rules with the comment `rpmgr`, and never touches yours. The gateway's page shows the
  firewall state of each gateway (off, applied, or failed with the reason) and in how many
  gateways each pool is open; the API has it as `GatewayStatus.firewall`. The provider's firewall
  in front of the host stays yours. (#968)

- The web UI shows the alerts that fire on the Overview, the instance's too for the Instance Admin,
  and tells Owners and Admins of a webhook endpoint that rpmgr disabled for failing, with a link to
  enable it again. The organisation settings gain the alert e-mails on or off and the alert types
  the organisation is e-mailed about. (#960)

- The alerts the controller evaluates can be read through the API: `ListAlerts` lists an
  organisation's alerts, the ones that fire unless the request asks for pending or resolved ones,
  for every member of the organisation, and `ListInstanceAlerts` lists the instance alerts for the
  Instance Admin. (#960)

- Live logs are useful on a healthy agent. A new live log starts with the agent's latest lines, up
  to 200 lines and 64 KiB after redaction, marked as earlier lines in the web UI and in `rpmgr
  logs`, with how many older lines are gone. Connectors and gateways now log what they do: the
  configuration applied with its routes, routes not ready, target health changes with the reason,
  data sessions opened and ended and, at debug level, each stream with its duration and bytes,
  never request contents or headers. The panel says "Connected – no new lines yet" with its level
  instead of "Waiting for the first line…". (#973)

- Webhook endpoints can be managed through the API: `WebhookService` creates, lists, changes and
  deletes an organisation's endpoints, rotates an endpoint's secret, lists its deliveries and sends
  a test event. The secret, `rpmgr_whs_…`, is shown once when it is made or rotated; after a
  rotation both secrets sign for 24 hours. Enabling an endpoint again clears a disable. Owners and
  Admins hold the new permission `webhooks.write`, which an API token can carry. The CLI
  follows. (#650)

- Audit export with proofs. After a step-up, `rpmgr audit export --out <file>` (an Owner or Admin
  for the org's chain, `--instance` for the instance chain as Instance Admin), or the API calls
  `ExportAudit` and `ExportInstanceAudit`, write a chain as JSON Lines: its entries with their
  hashes and its signed checkpoints, the entries after the newest checkpoint flagged. `rpmgr audit
  verify-export --ca-pin sha256:<base64> <file>` verifies the file on any machine against the CA's
  pin alone and finds an edited, removed or reordered entry or a forged checkpoint. An export is an
  `audit.export` entry in the chain, recorded again as a failure when it breaks off. The audit
  page has an Export button that does the same after a step-up. (#652, #653)
- A Webhooks page under Administration manages an organisation's webhook endpoints: it lists them
  with their state, creates, edits, enables again, rotates and deletes them, shows the signing
  secret once with a copy button, sends a test event and lists each endpoint's deliveries with
  their status, error and next retry. (#651)
- Webhooks carry the status events `agent.connect`, `agent.disconnect`,
  `apply.reject` and `route.status`, written once per change of state and bounded to one per
  subject per minute for a flapping agent or route.
- With a mail relay set, an alert's firing and resolving, and a webhook endpoint disabled for
  failing, are e-mailed to the organisation's Owners and Admins (the Instance Admins for an
  instance alert). The organisation settings `alert_email` and `alert_types` turn the alert e-mails
  off and choose the alert kinds, in the API and `rpmgr update settings`.
- Audit sinks: an Instance Admin sends the audit log's signed checkpoints, and optionally every
  entry, to a webhook receiver with `rpmgr create audit-sink` (also `get`, `list`, `update`,
  `delete` and `test audit-sink`, and `AuditSinkService` in the API), after a step-up. The signing
  secret is stored encrypted and never shown again. Each sink has a status with its last error,
  its backlog and the age of the oldest item not yet acknowledged, which also feed the metrics
  `rpmgr_audit_sink_backlog` and `rpmgr_audit_sink_oldest_unshipped_timestamp_seconds` and the
  alert "audit sink backlog". A receiver that refuses an item with a 4xx answer holds the sink at
  that item until it accepts it, and the status says so. (#654)
- Audit sinks can send to a syslog server over TLS: `rpmgr create audit-sink --kind syslog
  --address <host:port> [--ca-file <file>]`, RFC 5424 messages with RFC 5425 framing, the server's
  certificate verified against the given CA or the system roots. A syslog sink has the same
  status, backlog and alert as a webhook sink. (#936)
- Audit sinks can send to S3-compatible object storage: `rpmgr create audit-sink --kind s3
  --endpoint <url> --region <region> --bucket <bucket> --access-key-id <id> --secret-file <file>`.
  Every checkpoint, and with `--entries` every entry, is written as an object that the bucket's
  Object Lock in compliance mode keeps unchangeable; a bucket without Object Lock or a store without
  conditional writes is refused. `rpmgr verify audit --sink <name>` reads the bucket back, reports
  a gap or a chain rewritten under a checkpoint the bucket holds, and the sink's status shows the
  last verification. (#656)
- An Audit sinks page under Settings, for the Instance Admin, manages the audit sinks: it lists
  each with its state, target, last success, backlog and last error, creates and edits webhook and
  syslog sinks in a form with a section per kind, enables, disables, tests and deletes them. The
  signing secret is write-only in the page. (#657)
- Instance webhooks and private receivers: the Instance Admin manages the endpoints that receive
  instance events through `InstanceWebhookService`, and lists in the new instance setting
  `webhook_private_ranges` the private networks that organisations' receivers may use; a refused
  delivery names the range to list. Loopback, link-local, cloud metadata, multicast and broadcast
  addresses are never admitted. An organisation's endpoint may not name `localhost` or a loopback
  or link-local address, an organisation has at most 20 endpoints, and a caller's test events are
  rate-limited. (#935)
- The Instance Admin manages the instance's webhooks under Settings → Webhooks, with the signing
  secret shown once, and lists the private networks organisations' receivers may use in
  `webhook_private_ranges`, which the page checks entry by entry. The CLI gets `create`, `update`,
  `get`, `list`, `delete`, `enable`, `disable` and `test` for `webhook`, `list webhook-delivery`,
  and `--instance` for the instance's endpoints; `create webhook` and `update webhook
  --rotate-secret` print the secret once. (#651)
- Controllers and all-in-ones update over the air, on SQLite. An Instance Admin chooses "Update
  controller to x.y.z" on Settings → Updates, or runs `rpmgr create rollout --controller --release
  x.y.z`, after a step-up. The root updater takes a backup of the database first, kept as
  `rpmgr.backup` next to the previous binary, restarts the controller or hands an all-in-one
  over, and, when the new release fails after its migration, restores the backup and starts the
  previous version. An "Updating…" page follows the steps and goes back to the dashboard when the
  new version answers. A PostgreSQL controller is refused until its backup method exists, a
  controller older than v0.3.0 is updated by hand once, and the updater's unit now also writes
  `/var/lib/rpmgr`. (#1006)
- Zero-downtime restarts: gateways, connectors and all-in-ones restart and upgrade without
  refusing connections. `systemctl reload rpmgr-gateway` (and of an all-in-one) hands the
  listening sockets and sessions to a new process, `rpmgr handoff <role>` does the same for a
  connector, `install.sh --upgrade --restart` hands over where the running release can and says
  why where it cannot, and the over-the-air updater swaps a gateway or connector the same way,
  rolling back while the old process still serves when the new one is not ready. The units get a
  drop-in `handoff.conf` (`Type=notify`) that `rpmgr setup`, the install scripts and the updater
  write, so the first restart after it is a plain one. Needs v0.3.0 on both sides; QUIC and `udp`
  routes move after the old process exits, and an all-in-one's controller is briefly unavailable.
  Routes that only a connector pinned to `quic` serves are reset until the old process exits.
  Containers restart as before. (#884, #885)
- Gateways: passive health. A gateway passes over a connector at a priority whose targets refused
  or timed out several new connections in a row, for a back-off that grows with each failed try,
  then tries it again with one connection; a success brings it back. HTTP error statuses never count,
  and when every connector is passed over the gateway still tries one. Each gateway decides alone.
  (#632)
- Connectors: data sessions over WSS, for networks whose proxy intercepts TLS. A gateway gets a
  WSS hostname of its own (`rpmgr update gateway --wss-hostname`, the API's
  `Gateway.wss_hostname`) with a certificate from an upload or ACME; connectors on `auto` move to
  WSS when TLS to the gateway fails in its handshake, and `wss` pins it on a route, a connector or
  the instance (`--transport wss`). The connector's own TLS runs inside the WebSocket, so the proxy
  sees which gateway it reaches but none of the traffic. Connectors and gateways of earlier
  releases do not use WSS; a route on `wss` is not ready on such a connector. Data sessions and
  the `rpmgr_gateway_sessions` metric show the transport `wss`; the web UI sets the WSS hostname
  on the gateway's form and offers **WSS only** wherever it offers a transport. (#636, #637, #638,
  #639)

- Routes: tcp routes in `http_connect` mode share a CONNECT listener, one port of the organisation,
  and clients pick a route by name through it as through an HTTP proxy, with no proxy credentials,
  with basic auth over TLS, or with basic auth in the clear, which every write warns about. Set
  with `rpmgr create route --tcp --http-connect --authority … --connect-auth …`, the API's
  `TCPRouteSpec.listener_mode` and `connect`, manifests, and the web UI's route form, which keeps
  warning while basic auth in the clear is chosen. A TLS listener presents the uploaded certificate
  the route names, else one that covers its hostname, else one the ACME job obtains and renews.
  Gateways of earlier releases do not serve such routes. (#634, #635, #934)

- Routes: limits for a route as a whole, on every route type: open connections, flows or HTTP
  requests in flight, requests or new connections a second, and bandwidth in each direction, set
  with `rpmgr create route` and `rpmgr update route` (`--max-connections`,
  `--requests-per-second`, `--bandwidth`), the API or the web UI's route form. The gateways of the
  route's group share each limit; over it, HTTP gets 503 or 429 with `Retry-After`, TCP is reset
  and UDP dropped, and bandwidth slows data down. Access policies gain a per-client rate limit, on every route type:
  each client address, or IPv6 /64, may make so many requests, new connections or new flows a
  second, with a burst (`--rule rate-limit:<per second>[,<burst>]`, the web UI's policy form, or
  the API). A gateway of an earlier release does not get a route with limits or such a rule.
  (#622, #623, #624, #625, #628, #917)

- Connectors and gateways: live logs. An Owner or Admin follows an agent's log as it is written, in
  the **Live log** card of a connector's page, from **Live log…** in a gateway's row, with
  `rpmgr logs connector|gateway`, or with `LogService.StreamLogs`. Lines are redacted on the agent
  before they leave its host, filtered by level and text, and may be raised to debug while open;
  opening a log is audited. Built-in agents of an all-in-one have none. (#642, #643, #644, #645)

- Routes: active health checks. A route may have one TCP or HTTP check, which each connector runs
  against its own targets of the route, on their port or another one; new connections pass over a
  target that fails it, gateways pass over a connector whose targets of a priority are all
  unhealthy, and a route whose targets are all unhealthy is unavailable. Checks obey the connector's
  local policy. The route's status lists the unhealthy targets with the last failure, and the
  targets of connectors of earlier releases, which run no checks, as health not checked. Set in the
  **Health check** fields of the route form, with `rpmgr create route` and `rpmgr update route`
  (`--health-check` and the other `--health-*` flags), in the route's manifest, or as the route's
  `health_check`; the route's page shows each target's health with the last failure. (#629, #630,
  #631, #633)

- Gateways: a gateway group may replace its not-found, unavailable and maintenance pages with its
  own HTML, with the placeholders `{{hostname}}`, `{{status}}`, `{{message}}` and
  `{{request_id}}` filled in as escaped text. The pages run no script and load nothing from
  elsewhere. Set by the group's owner org in the **Pages** card of the group's page, which also
  previews each page exactly as visitors will see it, with sample values, with
  `rpmgr upload gateway-page` and `rpmgr remove gateway-page`, or `GatewayService.SetGatewayPage`;
  gateways of earlier releases keep the built-in pages. (#626, #627, #914)

- Updates: **Check now** on Settings → Updates, `rpmgr check release` and
  `ReleaseService.CheckReleases` check for new releases at once instead of at the next daily
  check, for an Instance Admin, audited. The page and `ListReleases` show when the last check ended
  and how: ok, failed with its error, or off. A check is refused while the release check is off,
  and shortly after the last one or while the release source limits requests, with the time to
  wait. (#890)

- Updates: easy rollouts, which update the chosen connectors and gateways one after another
  without stages to approve. A failed agent is marked and skipped and the queue continues, and the
  rollout pauses after a few failures in a row. **Roll out…** on Settings → Updates starts one by
  default: tick the agents, order them, start; the rollout card shows the agent whose turn it is,
  the queue and the failures. **Update to …** on each connector and gateway joins the running easy
  rollout of the controller's version or starts one. **Rollouts** switches to the staged rollouts
  of v0.2.0 (instance setting `rollout_mode`, `easy` unless set). `ReleaseService.CreateRollout`
  takes the mode and the queue (`rpmgr create rollout --easy --agent …`), and
  `ReleaseService.UpgradeAgents` updates single agents.
  Connectors and gateways report whether they take over-the-air updates (`over_the_air`). (#892,
  #893, #894, #895, #896)

- Routes: an http route can match on request headers, an exact value or presence alone, so that
  routes share a hostname and path prefix and a header such as `X-Env: beta` chooses between them;
  the route with more matching headers wins, the one created first a tie. Set with
  `rpmgr create route`/`update route --match-header`, the API's `header_matches`, manifests and the
  web UI's route form. Gateways of earlier releases never get such a route. (#617, #618, #628)

- Routes: an http route can set its own upstream response-header timeout, after which a request
  gets 504, and its own idle timeout for unused connections to its targets; 0 keeps the gateway's.
  Set with `--upstream-header-timeout` and `--upstream-idle-timeout`, the API, manifests and the
  web UI's route form. Gateways of earlier releases keep their own values. (#619, #628)

- Access policies: a **require-header** rule admits on HTTP routes only requests that carry a
  header with one of up to four values, such as the origin header a CDN adds, so that clients that
  go around the CDN get 403. The controller keeps only the values' SHA-256 and never shows a value
  again; gateways compare in constant time and remove the header before the request goes
  upstream. In the web UI's **Access policies** page, with a value generator, in `rpmgr create
  access-policy --rule require-header:<header> --header-values-file <file>`, and in manifests.
  Gateways of earlier releases do not serve a route that applies such a rule until they are
  upgraded. (#620, #621)
- Dashboard: after a restart with a hand-off, a "Restarting" card and a line on the page of the
  gateway, connector or all-in-one show the old process that is still draining: its open
  connections, UDP flows and sessions, since when it drains and when it ends at the latest. An
  Owner or Admin can end it at once with **End now**, `rpmgr update gateway <name> --end-drain`
  (or `update connector`), or the API methods `EndGatewayDrain` and `EndConnectorDrain`, after a
  step-up; the all-in-one's own agents need the Instance Admin. Needs v0.3.0 on the agent. (#1009)

### Changed

- Gateways: paths under `/.rpmgr/` on an http route's hostnames belong to the gateway and get its
  404 page instead of going to the upstream, and every header and trailer a client sends whose name
  starts with `Rpmgr-User-`, also spelt with `_`, is removed before a request goes upstream; both
  are kept for the gateway's own endpoints and OIDC sign-in. (#617)
- Web UI: the new-route and edit forms group their fields into titled sections, such as
  **Hostnames & matching**, **TLS**, **Upstream** and, for routes on a port, **Listener**, with a
  list beside the form, above it on a phone, that jumps to each section and marks one holding a
  field with an error. A failed save or
  preview puts the cursor in the first field with an error. Every field stays on the page. (#969)
- Command line: `rpmgr --help` lists the commands in sections, Resources, This host, Run a role
  and Session, and `rpmgr help updates` and `rpmgr help hand-off` list the commands of one task
  in the order they are used. `rpmgr updater install` and `apply`, which the install scripts and
  `rpmgr-update.service` run, no longer appear in the help; they work as before. (#966)
- Connectors: a connector now holds at most 1 024 connections to one target address for a TCP,
  TCP and UDP or TLS passthrough route that sets no connection limit, and refuses more with
  `OVERLOADED`; before, there was no bound. A route whose target serves more concurrent connections
  than that must set a connection limit above it. HTTP routes are not bounded. (#1052)
- TCP routes: the default idle timeout of a connection is now shorter, so that a connection that
  stalls does not hold a target's connection for an hour; the value is in
  [03](docs/03-connections.md#timeouts-keepalive-and-backoff). It applies to routes created from
  this release and when a route's timeout is cleared; a route keeps the value it has, and `0` still
  means none. (#1052)

### Removed

- `rpmgr upgrade connector|gateway`, which only the v0.3.0 pre-releases had: use `rpmgr create
  rollout --easy --release <version> --agent <agent>…`, or **Update** on the agent's page. (#966)

### Fixed

- Web UI: the route page marks a target as the HTTP/2 fallback for QUIC only when it serves, its
  connector has only HTTP/2 sessions, and neither the route nor the connector pins a transport.
  (#976, #977)
- The controller's update was never offered for a release found by the release check: the button
  stayed off with "The mirror does not hold it yet". With the release check on, the controller now
  also downloads the newest release of its channel that is newer than itself, at the next check or
  with "Check now". On an air-gapped install, upgrade by hand. (#1067)
- Connectors: a target that allows each client address only a few connections, as a remote desktop
  server does, is no longer locked out by stalled connections and by the connector's own health
  checks. A connector holds at most a bound of connections to one target address, for streams and
  checks together: the route's connection limit on a TCP, TCP and UDP or TLS passthrough route,
  else a default; a connection over it is refused with `OVERLOADED`, and the gateway tries another
  session and then resets the visitor. A check that cannot run for that reason, or that the target
  refuses while streams hold its connections, no longer makes the target unhealthy for a few
  checks, and a target or
  route that is unhealthy then says how many connections the streams hold as the likely cause.
  Set the route's connection limit to what the target allows one address. (#1052)
- `rpmgr_route_bytes_total` counts the bytes a stream carries, no longer the few bytes of the
  messages that open it, so a route that accepted a connection and moved nothing shows no bytes.
  (#1053)

- Web UI: a form no longer shows only "the request is not valid" when the API refuses a value. The
  policy, gateway group, gateway, API token and organisation forms check the name before they send
  it and show what is wrong beside the field, such as the rule for a resource name (1 to 63
  lowercase letters, digits and hyphens); every form names the field the API found wrong. (#987)
- Updates: a connector or gateway whose host has the updater's directory but not its enabled
  units, as the v0.1.0 install script and `rpmgr setup --no-unit` leave it, no longer announces
  over-the-air updates. It was offered a release it staged and nothing installed, until the
  rollout counted it as stalled; it is now listed as having no over-the-air updater, and the
  install script's `--upgrade --restart` installs the units and restarts the agent. The install
  script enables the updater before it starts the role, so that a new agent announces
  over-the-air updates from its first start. (#965)
- Health checks: adding a target or changing a route no longer turns every target of the route
  healthy for a while, down targets included, so that an unrelated edit does not send traffic to
  them. A target whose address and check are unchanged keeps its health, a changed check keeps the
  previous state until its first result, which runs at once, and a new target, or one removed and
  added again, is **unknown** until its first check, which runs at once: it gets no traffic while
  another target of its priority is healthy, and the route's status and the web UI show it as
  unknown. The first result decides either way, so a new target that fails shows its failure at
  once. (#996)
- Data sessions: a session no longer stays frozen when a peer stops reading several streams. The
  rule that resets streams without read progress for 30 s, once they hold more than half of the
  session's connection window, was written but never ran; it now runs on every QUIC and HTTP/2
  data session, so the other routes on the session flow again. A reader that merely pauses is left
  alone. (#1044)
- Data sessions: on QUIC, the stalled-stream rule acts when a session's window is full. Each QUIC
  session now gets a connection window of its own from the memory budget, as an h2 session does,
  at most 64 MiB with a stream window of at most a sixteenth of it, so that a few stalled streams
  of an internet client can no longer freeze a session. The window of a session is fixed when it
  starts; with many sessions the later ones get smaller windows, and a single stream on a long
  path can carry less than with the former 16 MiB stream window. (#1049)
- Restarts with socket hand-off: a visitor can no longer get the gateway's default certificate
  (`default.invalid`) while the new process takes over. The new process now accepts connections on
  ports 443 and 80 only once its first snapshot is applied; the old one serves until then. (#1061)

## [0.2.0] - 2026-10-24

### Added

- Install: both install scripts and `rpmgr setup` install the root updater and its state on every
  Linux host: `/var/lib/rpmgr-update/install.json` with the binary's path, variant and roles,
  `state.json` with the version floor and the highest manifest `seq`, and the
  `rpmgr-update.path`/`rpmgr-update.service` units, which they enable. The updater installs a
  staged release after verifying it, restarts the roles, and rolls back when one does not become
  ready. A host installed before the updater gets them from `install.sh --upgrade`; `rpmgr setup
  --no-unit` leaves the units out. Both scripts also keep the variant a host runs. (#850)

- Controller: the release mirror keeps the controller's own version, the version it ran before and
  the target of each running or paused rollout, with both variants; `ReleaseService.UploadRelease`
  and `rpmgr upload release` record a release for air-gapped installations or a signed downgrade,
  and `rpmgr release import` still fills the mirror from a directory. A rollout may target a
  recorded release the mirror does not hold yet: the mirror fetches it at once, also while the
  release check is off, and agents are offered it once the mirror holds it. (#839, #854, #610)

- CLI: `rpmgr list release`, `rpmgr upload release <dir>`, and the `rollout` commands (`create`,
  `get`, `list`, `list rollout-target`, `advance`, `pause`, `resume`, `cancel`) run a staged
  rollout from the command line, each change but a pause after a step-up. (#610)

- Updates: the Instance Admin runs a staged rollout from **Settings → Updates**: the releases the
  controller verified, an upload of a release's signed files for air-gapped installations, and a
  rollout that starts with test agents the page suggests, then continues to 25 % and to all agents
  with one button once a stage is done, showing the stages, the agents updated and the agents that
  need attention, update now or wait; a rollback or a stalled agent pauses the rollout. Agents
  download and stage the release for their root updater, honouring `auto_update: off` or `notify`
  in their local policy; connector and gateway lists show each agent's update state and warn when
  it is below the oldest version the controller accepts. (#611, #877)

- CLI: `rpmgr policy set-auto-update auto|notify|off` and `rpmgr policy set-update-channel
  stable|prerelease` set whether a connector or gateway host takes over-the-air updates and which
  releases, `prerelease` taking betas and release candidates too, without a restart. They refuse a
  policy file the root updater would not trust. (#897)

- Releases: a connector-only build of rpmgr, `rpmgr-<version>-<os>-<arch>-connector`, for every
  Linux architecture and, as the only build there, for Windows (amd64, `.exe`) and macOS (amd64,
  arm64). It runs the connector role and the commands of a connector host, links nothing of the
  controller, the gateway or the importer, and is less than a third of the full build's size.
  Both install scripts take `--variant connector`; the controller's mirror serves it for Linux.
  (#837)

- CLI: `rpmgr status`, `rpmgr diag transport` and `rpmgr diag clock` work on an all-in-one host.
  `status` reports its built-in gateway and connector, each marked built in, and the readiness of
  `rpmgr-all-in-one.service`; `diag` runs as the built-in connector. `rpmgr leave` is refused there
  with the reason, and the controller refuses a leave of the built-in agents in any case, as the
  API refuses to decommission them. (#810)

### Changed

- Tunnels: QUIC data sessions use quic-go v0.64.1, whose loss recovery no longer shrinks the
  congestion window for packets that were only reordered. On the benchmark runners a single QUIC
  stream without loss carried two to four times as much at 20 and 80 ms RTT as with v0.1.0. (#828)
- Connectors keep four QUIC data sessions to each gateway instead of one, each with its own
  congestion window, so that a loss slows a quarter of the streams; TCP + h2 stays at two
  connections. A gateway of v0.1.0 accepts them. A single connection is carried as before. (#825)

### Fixed

- Gateway: a gateway admits about eighty data sessions over TCP + HTTP/2 instead of nine. Each
  session's flow-control window now takes at most a sixteenth of the free window budget, down to a
  small floor, instead of half of it, so connectors beyond the fourth on TCP + h2 are no longer
  refused; later sessions get smaller windows. (#819)
- Gateway: a connector that restarts after it was killed gets its data sessions at once. The
  gateway kept the sessions of the killed process until their transport noticed, opened new
  connections on them, which were reset, and counted them against the connector's limit of
  sessions, so the restarted connector's sessions could be refused. A session that names a new
  start of the connector now closes those of its earlier start. (#849)
- All-in-one: a built-in gateway or connector whose identity is revoked as a whole, as a restore
  that applies a later revocation leaves it, no longer stops the start. The all-in-one replaces it
  with a new built-in gateway or connector, which keeps the old one's name and, for a gateway, its
  group and tunnel endpoints, for a connector, its route targets; the revocation stays, and the
  audit log records the replacement. (#805)
- All-in-one: the built-in connector follows the gateway group's public hostnames while it runs.
  It read them only at start, so after a hostname was added, its addresses were not refused as the
  host's own until the service restarted, and a removed one stayed refused. (#808)

### Security

- Controller: a password reset or a password change now ends the user's other unused reset links,
  so a link issued before the change can no longer set the password; a reset link of a disabled
  user sets no password. Severity low to medium; affects 0.1.0. (#812)
- Controller: a gateway's reports count only for what it serves: traffic counters of routes in its
  own gateway group, and data sessions of connectors with a target on such a route. A gateway
  could write traffic statistics for routes of other groups, and show data sessions for any
  connector of its org. (#821)
- Gateway: a request path with an empty, `.` or `..` segment, such as `//admin` or
  `/%2e%2e/admin`, also with `;` parameters (`/..;/admin`, `/;/admin`), or with a `\` or a
  control character, is refused with 400 before a route is chosen, also on port 80; so is an
  absolute-form request with an empty path (`GET http://host HTTP/1.1`). Before, such a path was
  routed by a broader route of the host, and a backend that resolves it served the path of a
  narrower route without that route's access policy. A path with `;` parameters, such as
  `/admin;jsessionid=1`, now belongs to the route its form without them matches. `CONNECT`
  requests are refused with 501. Medium severity; affects v0.1.0. (#813)
- Controller: an HTTP domain proof connects only to public addresses, so an HTTP claim whose name
  resolves to a loopback, private, link-local or other internal address fails with "the name
  resolves to an address that is not public"; through a proxy nothing changes. The last error of
  an HTTP claim names only the kind of failure, no longer the addresses, the resolver or the
  server's own text. A domain that resolves only on the local network is proved with a TXT record
  or marked trusted by the Instance Admin. (#822)
- Controller: a TXT domain proof asks the claimed zone's nameservers only at public addresses, so
  a zone whose NS records point at a loopback, private, link-local or metadata address gets no
  query there, and the claim's last error names only the kind of failure, no longer the addresses
  of the nameservers, the resolver or the controller. A zone whose nameservers are reachable only
  on the local network is marked trusted by the Instance Admin. Low severity; affects 0.1.0. (#823)

## [0.1.0] - 2026-10-19

### Added

- All roles: `rpmgr setup` sets a host up for its role: the user and directories, the boot file,
  the controller's init or the agent's enrollment, a connector's local policy and proxy, and the
  systemd unit, started and checked for readiness. It asks in full-screen forms, or in plain
  prompts without a terminal, and shows the plan before it changes anything; with `--yes` it takes
  every value from its flags. A connector's proxy is an `http://`, `socks5://` or `socks5h://` URL
  that the enrollment takes too, kept in a file only root reads; one with credentials comes from
  `--proxy-file` or the form, never the command line. Release candidates up to rc.8 wrote the
  proxy into a drop-in every user reads: run setup again and change the proxy's password. (#446,
  #448, #449, #569)
- All roles: one `rpmgr` binary for Linux on amd64, arm64, armv7 and riscv64 runs every role:
  `rpmgr controller`, `gateway`, `connector` and `all-in-one`, each from a strictly checked YAML
  boot file. `rpmgr version` names the build. (#174, #196, #260, #266, #267, #384)
- Controller: `rpmgr controller init` creates the boot file, the SQLite database, the
  key-encryption key (KEK, from a systemd credential or a file) and the internal CA, and prints a
  one-time link that creates the first user. Secrets in the database are encrypted under the KEK,
  and logs redact them. (#183, #184, #186, #187, #189, #199, #313, #375)
- Controller: all-in-one, the homelab default, runs a controller, a gateway and a connector in one
  process. `rpmgr all-in-one init` also creates the gateway group `default`, its public hostname
  the public URL's host if that is a valid one, with the enrolled gateway `local`, and the
  connector `local`, which publishes services on the same host as its local policy allows, never
  rpmgr's own ports, over in-memory data sessions. An all-in-one initialised before gets its
  connector at the next start. Its own gateway and connector cannot be decommissioned; after a
  restore on a new host, or from a backup older than their certificates, it enrolls them again at
  start. `rpmgr setup` asks for the connector's allowed and denied targets, and `rpmgr policy`
  reloads the all-in-one on a host without a separate connector. (#268, #269, #490, #494, #535,
  #537, #538, #540, #579)
- Controller: a controller without a public address can stay on a private network, published
  through a gateway that passes its hostnames through to it. (#285)
- Controller: serves `/install.sh`. The script downloads the controller's own release from the
  controller, verifies its signatures with OpenSSL 3, installs the binary, the boot file, the
  connector-local policy and a hardened systemd unit, and enrolls the host. It reads the
  enrollment token from a file, the environment or the terminal. The command the web UI shows
  downloads the script and runs it with `sudo`, so that a token typed at the prompt also arrives
  under sudo-rs, Ubuntu's `sudo` since 25.10. It is tested on Debian 12 and 13, Ubuntu 22.04, 24.04
  and 26.04, and Rocky Linux 9. (#328, #374, #376, #477)
- All roles: `rpmgr systemd-unit <role>` prints a hardened systemd unit for each role. (#375)
- All roles: an internal CA gives every controller, gateway and connector a short-lived certificate
  with a SPIFFE identity in the instance's trust domain. Agents renew it in time; an agent that
  missed its renewal re-authenticates within the grace period. (#195, #197, #198, #222, #223, #232)
- Gateway and connector: `rpmgr enroll --controller <url> --ca-pin <pin>` enrolls a host with an
  enrollment token. A token carries a checksum, so a mistyped one fails before any connection, and
  each certificate request is bound to the TLS connection it arrives on. (#200, #208, #209, #210)
- Controller: a revoked certificate or identity reaches every agent through a signed deny-list,
  which agents keep across restarts. A re-enrollment revokes the certificates it replaces. (#220,
  #224, #229, #326)
- Controller: the intermediate CA and the signing keys rotate on their schedule; agents then
  receive their configuration signed by the new key. (#230, #231)
- Controller: agents keep a control session to the controller on its port 443 and receive a signed
  configuration snapshot for each revision. They reject an invalid snapshot and run their
  last-known-good copy, also while the controller is unreachable. (#202, #207, #214, #217, #218,
  #219, #221, #261, #262)
- Gateway and connector: data sessions run over QUIC, or over TLS with reverse HTTP/2 where UDP is
  blocked. A connector keeps a session to every gateway of its routes and chooses each route's
  transport, `auto`, `quic` or `h2`, with happy eyeballs. (#236, #237, #238, #239, #240, #243,
  #244, #251)
- Gateway: data sessions, `tls_passthrough` routes and `http` routes share TCP and UDP port 443. A
  stalled stream is reset before it can freeze its session. (#205, #241, #242)
- Connector: reaches its gateways through an HTTP CONNECT or SOCKS5 proxy (`HTTPS_PROXY`,
  `ALL_PROXY`) where only a proxy leads out, and carries its control session inside a data session
  when no controller endpoint is reachable. (#245, #267, #286)
- Controller: its requests to the ACME CA, to GitHub and to a domain's HTTP token follow the proxy
  variables as the connector reads them, `ALL_PROXY` included; a proxy variable that is no proxy
  URL stops the start with a message that names the variable without its value. (#578)
- Connector: the connector-local policy, `/etc/rpmgr/policy.yaml`, limits the targets a connector
  dials, even for a compromised controller. A target is an address or a subnet, such as
  `10.0.0.1/16` (stored as `10.0.0.0/16`), with an optional port or port range such as
  `127.0.0.1:200-500`; without a port it means all ports. `deny_targets` refuses what it matches,
  whatever allows it. `rpmgr policy show`, `allow-target`, `deny-target` and their `remove-` forms
  edit it and reload the connector; a reload ends relayed connections the policy no longer allows.
  `rpmgr setup` and the install command take `--allow-target` and `--deny-target`. YAML anchors,
  aliases and merge keys make the file invalid. A connector of an earlier build reads a file that
  uses `deny_targets`, a target string, an entry without ports or a subnet with host bits as invalid
  and dials nothing, also after an automatic update rolls it back. (#247, #248, #249, #388, #524)
- Gateway: `tcp` routes take a public port from their gateway group's port pools, within the org's
  port quota, and carry each connection as one stream to a connector. (#234, #235, #254, #326)
- Gateway: `udp` routes carry each client flow as QUIC datagrams, or as frames on the `h2`
  transport. (#279, #281, #283, #284)
- Gateway: `tcp_udp` routes publish one port number with TCP and UDP, for services such as DNS:
  one route with one list of targets, its port taken from the gateway group's TCP and UDP pools
  and counted against both quotas; a target's PROXY protocol header goes on its TCP connections
  only. (#513, #534)
- Gateway: `tls_passthrough` routes pass TLS connections by server name to a connector, still
  encrypted. (#276, #278, #332)
- Gateway: `http` routes terminate TLS for their hostnames and proxy HTTP/1.1, HTTP/2, WebSocket
  and gRPC by hostname and path prefix, to HTTP, h2c or verified HTTPS upstreams (server name, CA
  bundle, optional SPKI pin). A target whose certificate nothing can verify, such as a
  self-signed one, may be checked by its pinned key alone, which "Trust the certificate it shows
  now" reads through the connector, or be marked unverified: the gateway then checks no
  certificate, and the web UI warns about it and marks the target. Stricter TLS settings end the
  target's open connections at once. (#292, #294, #296, #333, #516, #518, #521)
- Gateway: a route's targets may be on several connectors, and their priority and weight hold
  across connectors: a target of a higher priority is a failover that takes connections only while
  no connector has a ready target of a lower one, another connector's better target comes before a
  connector's own worse one, and one priority is shared by weight. A target that refuses or does
  not answer passes the connection to the next one, so the route still works, and HTTP connections
  the gateway keeps alive move back once a better target's connector is ready again. (#547)
- Gateway: `http` routes set `Forwarded` and `X-Forwarded-*` and keep a client's own only from the
  gateway group's trusted proxies. They can replace the `Host` header, set request and response
  headers, redirect or serve port 80, and send HSTS. (#297, #298)
- Gateway: a browser gets a page instead of bare text or a closed connection. A name no route
  serves shows "Site not available" (404) on port 80, and on port 443 with a certificate the
  gateway holds that covers the name, such as a route's wildcard one, or else after the browser's
  certificate warning. A route without a live target, or whose target refuses or does not answer,
  shows "Service unavailable" (503, 502, 504). Other clients keep getting text, and an upstream's
  own errors pass unchanged. On all-in-one, port 80 redirects only the controller's own name to
  its public URL. (#536)
- Gateway: an `http` route can be put in maintenance, with an optional plain-text message. Its
  gateways then answer every request its access policies admit with a "Down for maintenance" page
  (503) and send nothing to its targets; its certificate, HSTS and port 80 stay as they are. The
  route's status says `maintenance`, and the web UI has a "Maintenance" switch on the route's page,
  the CLI `--maintenance` and `--maintenance-message`. (#539)
- Connector: a route target is a host and port or a Unix socket, with a weight, a priority and
  optionally the PROXY protocol. (#249, #262, #334)
- Controller: route hostnames must lie under a domain the org has verified, by a DNS TXT record or
  by an HTTP token its gateways serve. An Instance Admin can mark a domain trusted without a proof.
  (#273, #276, #331, #332)
- Gateway: access policies hold IP allow and deny rules for every route type, and basic auth with
  argon2id-hashed passwords for `http` routes. A deny rule wins over every allow rule, whatever the
  order of the rules and of a route's policies; a gateway of a release candidate still lets the
  first matching rule decide until it is upgraded. A tightened policy also ends the open
  connections it now denies. (#299, #300, #338, #522)
- Controller: `http` routes get certificates through ACME, by HTTP-01 or TLS-ALPN-01 answered by
  every gateway that serves the name, from Let's Encrypt or another ACME directory. Renewal is
  automatic and can also be started on demand. A name that fails is tried again after waits
  growing from 1 min to 6 h, and each retry rehearses at Let's Encrypt's staging directory first,
  so a name the CA cannot validate yet does not use up the account's limits. (#303, #304, #305,
  #339, #479)
- Controller: obtains its own certificate through ACME when its public URL has a public DNS name;
  otherwise it uses the configured certificate or a self-signed one. (#306)
- Controller: `http` routes can use uploaded certificates instead, whose keys are encrypted under
  the KEK; gateways fetch them by hash and choose one by server name. CA bundles verify HTTPS
  upstreams. (#287, #288, #289, #339, #340)
- API: the controller serves a public ConnectRPC API over HTTP/2 and HTTP/1.1, to Connect, gRPC
  and gRPC-Web clients. Each method checks a named permission of the org roles Owner, Admin,
  Operator and Viewer, or of the Instance Admin. Lists are paged, updates take field masks and
  etags, and creates are idempotent by `request_id`. (#310, #311, #322, #333, #575)
- API: local accounts with argon2id passwords, cookie sessions, TOTP and recovery codes, and step-up
  for sensitive actions. Users change their own password, and one-time links reset it. (#312,
  #313, #314, #316, #321)
- API: orgs with members and roles. Invitations and password resets are one-time links, also sent
  by e-mail when an SMTP relay is configured. (#318, #319, #349)
- All roles: administrators recover other users' accounts after a step-up, in the web UI, with
  `rpmgr` and through the API: a password-reset link, by an Owner or Admin for their members and by
  the Instance Admin for anyone, and the removal of a lost second factor, by an Owner or the
  Instance Admin, which ends the user's sessions. An Owner or Admin recovers only users all of whose
  organisations they hold, and no Instance Admin. The Instance Admin grants and revokes the Instance
  Admin role on the new Users page or with `rpmgr update user`; the last one keeps it. (#583, #585)
- API: personal API tokens for the CLI and scripts, each bound to one org and limited to
  permissions its owner holds; a token can step up. (#320, #346)
- API: services for gateway groups, gateways, port pools and quotas, enrollment tokens and install
  commands, connectors (status, data sessions, decommissioning, purging ephemeral ones), domains,
  routes and their targets, access policies, certificates, CA bundles, settings and the PKI status.
  (#322, #323, #326, #328, #329, #330, #331, #332, #333, #334, #338, #339, #340, #341)
- Controller: decommissioning a connector, `rpmgr leave` and the purge delete its route targets
  and each route left with no target, so its ports and hostnames are free again; the UI names
  those routes before, the API and the CLI after. Gateways listen only on the ports of routes a
  connector serves, and a refused port names the route that holds it. (#492)
- API: every write returns its revision, and the apply status says how far the agents are with it.
  A route can be previewed before it is saved, routes report their observed status, and
  configuration and status changes stream to clients. (#335, #336, #337)
- API: an org's resources export as YAML manifests. (#341, #342)
- API: a request message holds at most 4 MiB, also once decompressed; a larger one is refused
  before it is handled. (#582)
- CLI: `rpmgr login` signs in with a personal API token. Verb-first commands (`get`, `list`,
  `create`, `update`, `delete`, `enable`, `disable`, `preview` and more) cover every resource of the
  API, with table, YAML or JSON output. Flags may stand before or after a command's arguments, as
  in `rpmgr get route web -o yaml`; `--` ends them. (#342, #344, #345, #346, #347, #348, #349,
  #574)
- Gateway: a drained or disabled gateway lets its open connections finish within the drain period;
  `rpmgr drain gateway` starts a drain. (#347, #349)
- UI: the controller serves an embedded web UI under a strict Content Security Policy, with
  first-run setup, sign-in with a second factor, password resets, step-up in place, and an account
  page for profile, theme, password, authenticator, recovery codes, sessions and API tokens. (#356,
  #359, #360, #362, #363)
- UI: routes can be listed, created with a preview, edited with conflict resolution, switched on
  and off while the apply status follows live, given targets, and deleted after a confirmation.
  TCP and UDP routes are shown at their gateway group's public hostnames, such as
  `eu.example.net:25432`. (#363, #364, #365, #366, #472, #490, #494)
- UI: pages for connectors with an enrollment dialog, gateway groups, gateways and port pools,
  domains, certificates and CA bundles, access policies, and members and invitations. A connector
  is switched on and off on its page; the overview counts neither disabled connectors nor drained
  gateways as offline. (#366, #367, #368, #369, #508)
- UI: an overview with traffic and what needs attention, traffic per route, the audit log with
  chain verification, org and instance settings, the PKI page, read-only YAML views with export,
  and a command palette. (#370, #371, #372)
- UI: a sidebar groups the pages, and is a menu on narrow screens. The top bar holds "Go to…", a
  switch for the light, dark or system theme, which saves it to the profile, and the user menu.
  Both themes keep text contrast at WCAG 2.2 AA. The overview leads with a figure per area, the
  traffic of the last 24 hours and what needs attention. Every page uses the same page header,
  cards, tables, status badges and empty states, and fills the window's width, with long forms in
  columns on wide screens. The foot of the sidebar names the version the controller runs.
  (#460, #461, #462, #463, #464, #465, #482, #507)
- UI: a field a form needs has a red asterisk after its label, also while it is needed only
  because of another field, such as the sender address once a mail relay is set. Screen readers
  announce the field as required. (#491, #494)
- Controller: every change, sign-in and token use is recorded once in a hash-chained audit log per
  org and one for the instance, with signed checkpoints and retention. The API and the UI list and
  verify the chains. (#194, #311, #350, #351, #352)
- All roles: an admin listener serves `/healthz`, `/readyz` and Prometheus metrics for sessions,
  streams, routes, ACME certificates, audit checkpoints and refusals. (#233, #352, #353)
- Controller: gateways report each route's traffic, which the controller rolls up hourly and daily
  for the API and the UI. (#353, #354)
- All roles: OpenTelemetry traces over OTLP/HTTP, off by default; public requests are traced
  through the tunnel. (#355)
- Controller: `rpmgr backup` writes the database, the revocation log and the audit checkpoints into
  one archive while the controller runs. The revocation log can also be shipped to a filesystem
  sink. (#377)
- Controller: `rpmgr restore` restores a backup with a new database epoch and re-applies every
  revocation made since it. When those may be incomplete, it fails closed into a read-only restore
  review: Owners confirm their orgs, the UI shows a checklist, and `rpmgr restore confirm` ends the
  review. (#378, #379, #381)
- Controller: local administration on the controller host with `rpmgr migrate`, `ca status`,
  `ca rotate-intermediate`, `kek status`, `kek rotate` and `user reset-password`. (#313, #382)
- Gateway and connector: `rpmgr status`, `rpmgr leave`, `rpmgr diag transport` and
  `rpmgr diag clock` on agent hosts. (#383)
- Controller: checks GitHub Releases daily for its own version (setting `release_check`, on by
  default), verifies the signed release and mirrors it under `/dl/` for installs.
  `rpmgr release import` fills the mirror from a directory for air-gapped installations. (#373,
  #374)
- Install: a global install script, attached to every release as `install.sh`, downloads the
  release from GitHub, verifies it with the release root keys it embeds, installs the binary, the
  user `rpmgr` and its directories, and offers to run `rpmgr setup`. On a host that has rpmgr,
  `--upgrade` replaces only the binary and then names what is left to do, and `--restart`
  restarts the rpmgr services that run and checks that they stay up. (#445, #554)
- Releases: reproducible builds with an SPDX SBOM, SLSA provenance attestations and a signed
  release manifest; distroless, nonroot multi-arch images at `ghcr.io/felix-homelab/rpmgr`, signed
  with cosign. (#384, #385, #434)
- Docs: a user guide in `docs/guide/` covers concepts, a quick start, every task in the web UI
  and on the command line, a page per web UI screen with its screenshot, and references for the
  command line (generated from the binary), the boot files, the local policy file, the environment
  and the API. (#565)

[Unreleased]: https://github.com/felix-homelab/rpmgr/compare/v0.4.1...HEAD
[0.4.1]: https://github.com/felix-homelab/rpmgr/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/felix-homelab/rpmgr/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/felix-homelab/rpmgr/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/felix-homelab/rpmgr/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/felix-homelab/rpmgr/releases/tag/v0.1.0
