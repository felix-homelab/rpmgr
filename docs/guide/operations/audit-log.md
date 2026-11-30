# Audit log

rpmgr records every change and every security event in an audit log that can prove it was not
altered. This page is for Owners and Admins who review what happened in their organisation, and for
the Instance Admin, who also reviews the instance: it covers what is recorded, how to read and
verify the log, signed checkpoints, and how long entries are kept.

## What is recorded

- **Every request that changes something**, through the web UI, the command line or the API,
  whether it succeeded, failed or was refused. Requests that only read are not recorded
  ([04](../../04-security.md#audit-log)).
- **Security events**: sign-ins and failed sign-ins, step-ups, sign-outs; API tokens made, used and
  revoked; enrollments, re-enrollments and failed enrollments; revoked identities and certificates;
  authenticators set up or removed; password resets and changes; members added, changed and
  removed.
- **Work the controller does on its own**, with the actor type `system` and the job as the actor,
  such as `acme` or `purge-agents`: ACME certificates, the purge of ephemeral connectors, the
  removal of old entries.
- **Local administration** on the controller host, such as `rpmgr ca rotate-intermediate`,
  `rpmgr kek rotate`, `rpmgr restore` or `rpmgr user reset-password`, with the actor `local-cli`.
- **Agents' own actions**, with the actor type `agent`: an enrollment, and `rpmgr leave` with the
  routes it deletes.

A failed sign-in is recorded the same way for an unknown address as for a wrong password, and a
failed enrollment with its address and reason, never the token. Refusals of a rate limit to an
anonymous caller are not recorded, so that a flood cannot fill the log; a metric counts them
instead ([Monitoring](monitoring.md#metrics)).

Each entry holds:

| Field | Web UI | What it holds |
|---|---|---|
| `seq` | **Entry** | Its place in its chain, from 1 |
| `time` | | When it was recorded |
| `actorType`, `actorId` | **Actor type** | `user`, `agent`, `system` or `anonymous`, and the user, agent or job |
| `credentialId` | **Credential** | The session or API token it acted with, never the secret |
| `authMethod` | **Authentication** | How it signed in: `session`, `token`, `pwd+otp` … |
| `ip`, `userAgent` | **Address**, **User agent** | The client |
| `requestId` | **Request ID** | The request's ID, as the API's `Rpmgr-Request-Id` header returns it |
| `action` | | What was done: the API method, such as `rpmgr.v1.RouteService.UpdateRoute` or `rpmgr.v1.AuthService.Login`, or a named event, such as `token.create`, `token.use`, `identity.revoke`, `route.delete`, `connector.enroll`, `connector.reenroll`, `agent.enroll` (a failed enrollment), `ca.rotate_intermediate`, `ca.root_offline`, `ca.root_compromised`, `ca.request_intermediate`, `ca.import_intermediate`, `ca.new_root`, `ca.request_new_root`, `ca.drop_root`, `ca.abort_new_root`, `audit.export` or `audit.prune` |
| `targetType`, `targetId` | | The kind and ID of what it was done to |
| `result` | | `success`, `failure` or `denied` |
| `diff` | | The request, with its secrets replaced |
| `reason` | **Reason** | A reason or detail, if any |

A change that the log records as a success is also an event, which a webhook can receive; its type
is made from the action, such as `route.update` from `rpmgr.v1.RouteService.UpdateRoute`. Every
type is in the [event reference](../reference/events.md).

An API token's use is recorded when its first use, or a use from a new address, is written, not on
every request; every request it makes names it as the credential.

## Chains

Entries form **hash chains**: each entry's hash covers the one before it, so an entry that is
changed, removed or put in another place breaks the chain from there on.

- **Each organisation has its own chain**, with its members' changes and events. Its Owners and
  Admins read it (the permission `audit.read`).
- **The instance chain** holds what belongs to no organisation: failed sign-ins, failed
  enrollments, local administration, and the Instance Admin's changes to the instance. Only the
  Instance Admin reads it.

## Read the log

### With the web UI

1. Open **Audit log**. It shows **This organisation**'s entries, newest first. The Instance Admin
   can switch to **The instance**.
2. To narrow it down, fill in **Action, exactly** (the whole action, such as `route.delete` or
   `rpmgr.v1.RouteService.UpdateRoute`), **Actor ID** (a user's `usr_…`, an agent's ID, or a job
   such as `acme` or `local-cli`), or both, and select **Filter**.
3. Open an entry to see its details and the request it recorded. **Older entries** loads more.

### With the API

The command line exports a chain ([Export a chain](#export-a-chain-with-its-proofs)) but does not
list entries; use the API with a token that has the scope `audit.read` ([API](../reference/api.md)):

```sh
curl -sS https://panel.example.com/rpmgr.v1.AuditService/ListAuditEntries \
  -H "Authorization: Bearer $RPMGR_TOKEN" -H "Content-Type: application/json" \
  -d '{"orgId":"org_01M4ZEHHDQE4HAJFN45X0ZD08D","action":"route.delete","pageSize":100}'
```

`ListInstanceAuditEntries` reads the instance chain, for a token of the Instance Admin with the
scope `instance.admin`. Both page with `pageToken`, newest first.
To take a chain off the controller with its proofs, see
[Export a chain with its proofs](#export-a-chain-with-its-proofs).

## Verify a chain

Verification walks a whole chain from its start, or, once retention removed its first entries, from
the signed checkpoint just before the first entry left. It checks every entry against its own hash
and its predecessor's, then compares the last entry with the chain's recorded head, so a missing
entry, a changed one, one out of order or a cut-off end is found. It also checks every signed
checkpoint of the chain: its signature, and that it matches the entry it covers.

- **Web UI**: on **Audit log**, select **Verify the chain**. It answers
  **The chain is intact up to entry 31.** and
  **Its last signed checkpoint covers entry 14, from …**, or
  **The chain is broken at entry …:** with what is wrong there.
- **API**: `AuditService.VerifyAuditChain` with the org's ID, or `VerifyInstanceAuditChain`:

  ```json
  {"verification":{"intact":true,"headSeq":"31","lastCheckpoint":{"seq":"14","time":"2026-10-15T09:34:12.001231Z","keyId":"f20eb22453c4309d9eaf7888b1329e0396875e31807e515a66f919488a9f9a84"}}}
  ```

A broken chain means someone with access to the database changed it, or the database was damaged.
Keep the database as it is, compare it with a backup and the checkpoints, and treat the instance as
compromised until you know which.

## Export a chain with its proofs

An export is a file that proves itself: it holds a chain's entries, the hashes that link them and
the signed checkpoints, so that it can be verified away from the controller. Exporting takes the
permission `audit.read` for an org's chain, or the Instance Admin for the instance chain, and a
step-up ([Step-up](../../04-security.md#human-authentication-and-sessions)).

`AuditService.ExportAudit` (an org's chain) and `ExportInstanceAudit` (the instance chain) stream
the chain as JSON Lines, in parts of lines:

1. The first line is the header: the format (`rpmgr-audit-export/1`), the chain, the seq of its
   first and last entry, the seq of its newest checkpoint (`anchored_seq`) and the certificates the
   checkpoints verify with.
2. Then each entry with every field the hash covers, `prev_hash` and `hash`, and each checkpoint
   after the entry it covers. After retention removed the first entries, the export starts with the
   checkpoint that anchors the first entry left.
3. Entries after the newest checkpoint are flagged `unanchored`. No signature covers them yet; a
   later export, made after the next checkpoint, anchors them.

### With the command line

```sh
rpmgr audit export --out audit-org.jsonl
```

writes your org's chain to a new file (mode 0600; an existing file is never replaced), asking for
a step-up on the terminal. `--instance` exports the instance chain, `--out -` writes standard
output. Verify the file on any machine, with no access to the controller, using the pin of your
CA's root, which the join command and **Settings → PKI** show:

```sh
rpmgr audit verify-export --ca-pin sha256:<base64> audit-org.jsonl
```

It checks that the entries link and hash as the chain does, that every checkpoint carries a
signature of a key your CA certified for audit checkpoints, and that nothing was removed,
reordered or edited. After a [root rotation](pki.md#rotate-the-root), use the **old** root's pin
for an export that spans it: the new root's pin verifies only what was signed under the new root. An older export, or one
that reaches back before a rotation, needs the old root's pin: keep it.
After a root was replaced as compromised ([PKI](pki.md#the-root-if-it-leaked)) nothing links the two
roots: an export made after it leaves out the checkpoints of the old root and verifies with the **new**
pin; it proves the entries link and the new key's checkpoints match them, as of the replacement, and
nothing about the omitted ones. An export made before the replacement verifies with the old pin. If retention had cut the chain
before the replacement, the export starts after the new key's checkpoint and proves nothing of what is
before it. A chain that does not verify is never given a checkpoint of the new key, whether when the root is
replaced or later by the checkpoint job, which logs an error instead; its export does not verify with
the new pin. A failure says at which entry and exits 1. Entries after the newest
checkpoint are reported as not yet anchored. An export proves the chain as of its newest
checkpoint: a cut-off file is found only if its end no longer matches its header, so compare the
newest checkpoint with a copy you keep elsewhere, such as `audit-checkpoints.log` in a backup.

Every export is an entry in the chain, `audit.export`, written before the chain is read. An export
that breaks off is recorded a second time with the result `failure`.

## Signed checkpoints

Anyone who can write to the database could rewrite a whole chain and recompute its hashes. Signed
**checkpoints** guard against that: the controller regularly signs each chain's head with the CA's
audit-checkpoint key ([PKI](pki.md)), on a schedule in
[03](../../03-connections.md#timeouts-keepalive-and-backoff). A checkpoint is stored in the
database and appended to `/var/lib/rpmgr/audit-checkpoints.log`, which every backup includes. Each
line of that file carries the signer's certificate, so it can be checked with the CA's
certificates alone.

The metric `rpmgr_audit_checkpoint_age_seconds` tells how long the oldest entry has waited for a
checkpoint. Both copies are on the controller's host, so on their own they protect only against an
attacker who can change the database but not the host. An external sink keeps a copy elsewhere
([below](#ship-the-log-to-an-external-sink); [04](../../04-security.md#audit-log)).

## Ship the log to an external sink

An Instance Admin can send the log's signed checkpoints, and optionally every entry, to a webhook
receiver, so that a copy lives where no one with access to the database can change it. Every
change below asks for a step-up.

```sh
rpmgr create audit-sink --name siem --kind webhook --url https://siem.example.com/rpmgr \
  --secret-file ./siem.secret --entries
rpmgr test audit-sink siem
rpmgr list audit-sink
```

The secret signs each delivery in the `Rpmgr-Signature` header, which the receiver verifies; keep
it in a file other users cannot read. It is stored encrypted, never shown again and left out of the audit log; to
replace it, run `rpmgr update audit-sink siem --secret-file ./new.secret`. `rpmgr get audit-sink
siem` shows the sink's status: when it last succeeded, its last error, how many items it has not
acknowledged and since when. `--enabled=false` pauses shipping; a sink catches up from where it
stopped. `rpmgr delete audit-sink siem` removes the sink and its position, and what the receiver
holds stays there.

Each delivery has the event type `audit.checkpoint` or `audit.entry`, and its `Rpmgr-Event-Id` is
the ID of the checkpoint or entry, which a receiver uses to drop repeats: shipping is at least
once. If the receiver answers with a client error such as 404 or 401, the sink stops at that item
and says so in its last error until the receiver accepts it; fix the receiver or the sink's URL or
secret. The details and the alert are in [04](../../04-security.md#audit-log) and
[10](../../10-operations.md#audit-sink-backlog).

The Instance Admin can do the same in the web UI, under **Settings**, **Audit sinks**: it lists
each sink with its state, last success, backlog and last error, and makes, edits, tests, switches
and deletes sinks ([Settings](../web-ui/settings.md#audit-sinks)), including object-storage sinks
with their verification. The secret is write-only there too.

To send the log to a syslog server instead, use the kind `syslog`. The server must accept RFC 5424
messages over TLS (RFC 5425, usually port 6514), and its certificate must name the host you give.
Pass the CA that signed it with `--ca-file`; without the option the system's roots are used. A
syslog sink has no secret.

```sh
rpmgr create audit-sink --name syslog --kind syslog --address logs.example.com:6514 \
  --ca-file ./logs-ca.pem --entries
rpmgr test audit-sink syslog
```

Each checkpoint or entry is one message with the same JSON as a webhook delivery. Syslog confirms
nothing to the sender, so after a dropped connection the sink sends the batch again; a receiver
may see an item twice, and the `id` in the JSON tells repeats apart. If the last error says the
certificate is not signed by a CA of the sink's bundle, check the file passed to `--ca-file`.

To send the log to S3-compatible object storage, use the kind `s3`. The bucket must have Object
Lock enabled (which needs versioning) and the store must support conditional writes; the sink
refuses a bucket that does not, when you create it and when you test it. Every checkpoint, and
with `--entries` every entry, is written as its own object that not even the sink's own access key
can change or delete until its lock ends, 365 days unless you set `--retention-days`. The access
key needs the right to write and read objects and to list the bucket. The secret key comes from a
file and is write-only like a webhook's secret.

```sh
rpmgr create audit-sink --name vault --kind s3 --endpoint https://s3.example.com \
  --region eu-central-1 --bucket rpmgr-audit --access-key-id AKIAIOSFODNN7EXAMPLE \
  --secret-file ./vault.secret --entries
rpmgr test audit-sink vault
```

Each save, update and test of the sink leaves a probe object under `audit/probe/`, which stays
locked for a short time and cannot be deleted before that ends. Objects lie under `audit/<chain>/`, where the chain is an org's ID or `instance`. To check that
the log still matches what the bucket holds, run `rpmgr verify audit --sink vault` (after a
step-up). For each chain it prints the last checkpoint that verified and any gap, an item the
bucket lacks, or problem, such as a chain that was rewritten under a checkpoint the bucket holds;
the command exits with 1 unless every chain is intact. `rpmgr get audit-sink vault` shows the
outcome of the last verification. If the last error says an object holds other bytes than the
item, do not retry: someone wrote under that key, so look at the object and verify the sink.

## How long entries are kept

Entries are kept for the instance's **audit retention**, which the Instance Admin sets: under
**Settings**, in **Audit log**, **Keep audit entries (days)**, within the range the form shows
([10](../../10-operations.md#runtime-settings-ui--settings)). With the command line:

```sh
rpmgr update settings --instance --set audit_retention=730d
```

Old entries go only as a whole beginning of a chain, up to a checkpoint, so that the rest still
verifies from that checkpoint. Each removal is recorded in the chain as `audit.prune`. A longer
retention keeps more history in the database and in backups.

## Related records

- **Revocations** are also written to a separate revocation log outside the database, which a
  restore replays, so that restoring an old backup cannot bring back a revoked credential
  ([Backup and restore](backup-and-restore.md); [04](../../04-security.md#revocation-log)).
- **Requests**: every recorded API request answers with `Rpmgr-Request-Id`; look the ID up in the
  entry's **Request ID** to find what a script did.
