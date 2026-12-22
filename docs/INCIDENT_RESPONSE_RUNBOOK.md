# EIS Incident Response Runbook

Status: operator runbook (M6). Related:
[EIS_SECURITY_ARCHITECTURE.md](EIS_SECURITY_ARCHITECTURE.md),
[EIS_THREAT_MODEL.md](EIS_THREAT_MODEL.md),
[M6_SECURITY_BASELINE.md](M6_SECURITY_BASELINE.md).

## 1. Ground rules

- **Preserve evidence first.** Never edit, delete, repair, truncate or "clean up" the
  database, audit chain, backups or logs before preserving a copy. EIS never repairs a
  damaged chain automatically, and neither should an operator during response.
- **Do not read secrets into transcripts.** Never paste API keys, tokens or `.env` contents
  into tickets, chats or model prompts. EIS output is content-free by design; keep it that
  way.
- **Work from a preserved copy.** Run read-only checks (`eis integrity check`, `eis backup
  verify`, `eis egress ledger`) against a copy or the untouched original; only restore into
  a new destination.
- **Contain before recovering.** Rotate credentials, stop `eis serve`, and isolate the host
  before restoring service.
- Every step records: timestamp, command, safe output (codes/counts/hashes), and operator.

## 2. First 15 minutes (all incidents)

1. Preserve: copy the data directory (`db/`, `backups/`, `skill-quarantine/`) and logs to
   write-once media if available. Record hashes (`Get-FileHash`/`sha256sum`).
2. Snapshot state with safe commands:
   - `eis integrity check --deep`
   - `eis backup verify <backup>` for the latest known-good backup
   - `eis egress ledger --limit 100`
   - `eis audit verify` and, through the authenticated API, `GET /api/v1/audit/events`
     metadata (there is no `eis audit events` CLI command)
   - `eis doctor`
3. Stop writers: stop `eis serve` and any running CLI tasks. Do not run new approvals or
   executions.
4. Rotate the API token (`eis api-token`) and any provider/cloud credentials if compromise
   is suspected.
5. Open an incident record (`eis knowledge incident add ...`) on a working copy only after
   evidence is preserved; never include secrets or raw prompts.
6. Decide: contain in place or rebuild from verified backup (section 4).

## 3. Playbooks

### 3.1 Audit tampering (chain mismatch, unexpected head)

- **Detect:** `eis integrity check` reports `audit_chain_invalid`; `eis audit verify` fails;
  head hash differs from an external anchor receipt.
- **Contain:** stop all writers, preserve the database and its WAL files, rotate the token.
- **Preserve:** copy `db/eis.sqlite3`, `-wal`, `-shm`, backups and logs; record hashes.
- **Recover:** identify the last verified backup or anchor prefix. Do **not** edit the chain.
  Restore a verified backup into a new destination and point a new instance at it.
- **Verify:** `eis backup drill <backup>` then `eis integrity check --deep` on the restored
  copy; confirm the anchor receipt if configured.

### 3.2 Compromised credentials (provider key, API token, cloud key)

- **Detect:** unexpected provider usage, `egress_ledger_events` entries you cannot explain,
  provider billing alerts.
- **Contain:** revoke/rotate the credential at the provider and locally (`eis api-token`,
  environment/secret manager). Delete any local copy; do not echo it.
- **Preserve:** export the egress ledger (`eis egress ledger --limit 100`) and audit events;
  they contain no secrets.
- **Recover:** restart with new credentials; review consents (`eis consent list`) and revoke
  anything unexpected.
- **Verify:** a fresh provider check without a live call (`eis provider-check`), and a
  successful bounded run with the new credential.

### 3.3 Suspicious egress

- **Detect:** unexpected hosts/ports in `eis egress ledger`; `egress_denied` spikes;
  `private_address` or `loopback_resolution` denials; policy rules you did not add.
- **Contain:** remove the policy allow, stop writers, block the destination at the host
  firewall, rotate credentials.
- **Preserve:** ledger and audit excerpts (safe metadata only), the policy file.
- **Recover:** investigate the source (plugin/skill/operator change), then restore a known
  policy.
- **Verify:** `eis egress status` shows default deny and no unexpected allows.

### 3.4 Failed sandbox isolation

- **Detect:** `isolation_unavailable`, T2 probe failures, container escape indicators.
- **Contain:** stop execution, do not retry in T1 for untrusted content (T2 requirement never
  falls back), terminate containers (`docker ps`/`podman ps` review), rotate credentials.
- **Preserve:** `eis doctor`, probe output metadata, container logs (not secrets), database.
- **Recover:** fix the container runtime/profile; if compromise is suspected, rebuild from a
  verified backup on a clean host.
- **Verify:** real T2 probe passes before re-enabling execution.

### 3.5 Corrupted database

- **Detect:** `eis integrity check --deep` reports `database_integrity_failed` or
  `database_unreadable`; SQLite errors; failed references.
- **Contain:** stop writers; copy the database plus WAL/SHM immediately.
- **Preserve:** never run `VACUUM`, repair tools or migrations on the original; keep the
  copy.
- **Recover:** `eis backup verify <backup>` and `eis backup drill <backup>`; restore into a
  new destination (`eis backup restore <backup> <new_dir> --confirm`), then switch
  `EIS_DATA_DIR` after verification.
- **Verify:** `eis integrity check --deep` on the restored database; confirm counts and the
  audit head against the manifest.

### 3.6 Interrupted execution (crash, power loss, cancelled run)

- **Detect:** task/plan/delegation/synthesis or execution records stuck in a running state;
  `execution_unverified`, `delegation_unverified`, `synthesis_unverified`.
- **Contain:** do not blindly retry. A consumed approval without evidence must not be
  repeated.
- **Preserve:** the records and audit chain.
- **Recover:** explicit recovery only (`eis task resume`, `eis plan resume`,
  `eis delegation recover`, `eis synthesis recover`); a new attempt is a new approved
  operation.
- **Verify:** terminal records exist, no duplicate provider calls in `model_calls`, and the
  audit chain verifies.

## 4. Restore procedure

1. `eis backup verify <backup>` - must print `status=verified`.
2. `eis backup drill <backup> --report <private-report>` - isolated restore plus integrity,
   foreign-key, audit-chain, manifest and artifact verification. Never touches the live
   database.
3. `eis backup restore <backup> <new-empty-destination> --confirm` - refuses existing
   destinations and the live data directory.
4. Point a new process at the restored data directory (`EIS_DATA_DIR`) and re-run
   `eis integrity check --deep` before serving traffic.
5. Keep the original database preserved until the incident is closed.

## 5. Platform limitations

- **Windows:** T1 is not a security boundary; untrusted content requires T2, which is
  unavailable on Windows hosts. Job Object termination covers the process tree where
  supported, but a compromised process or kernel is out of scope. File locking and
  read-only modes differ from POSIX; preserve copies before opening anything read-write.
- **macOS/Linux:** T2 depends on a working container runtime and a digest-pinned image; a
  partial configuration refuses execution rather than falling back.
- Hosted-runner CI is not a production environment; a green runner is point-in-time
  evidence, not proof against a compromised runner or kernel.

## 6. Operator responsibilities

- Provision and verify the external anchor bucket (S3 Object Lock) and branch protection.
- Run the monthly restore drill and record the report.
- Rotate credentials and the API token on a schedule and after any suspicion.
- Keep backups private; they may contain incident text, prompts, approvals and paths.
- Never store secrets in incident text or prompts.
