# Incident storage and review

Apply `2026_12_05_000006_scope_security_incidents` before deploying the updated incident workers or dashboard. It adds application scopes, compare-and-set revisions, assignment and review history. Keep the application identifier stable across web and queue workers. Changing it selects a different incident namespace.

## Persistence and legacy data

`ConfiguredIncidentStore` validates and redacts at its persistence boundary, including direct adapter calls and old queue payloads. Unknown top-level fields and finding evidence are discarded. Recursive explanation budgets cannot consume the finding envelope's independent budget. Invalid decisions, tenant identifiers, occurrence timestamps and oversized records fail before storage or event delivery. Application and tenant identifiers participate in aggregate and occurrence deduplication. Duplicate retries do not increment occurrence counts or emit a second stored event.

Existing database rows remain unassigned. A shared database cannot safely infer which application owns a legacy record. They are excluded from dashboard queries, exports, console listings, reports and application pruning. Do not blanket-backfill them to the application performing the migration. An explicit audited adoption workflow and complete upgrade qualification remain unfinished. Drain old incident jobs before this migration; legacy occurrence identifiers differ from newly scoped identifiers, so arbitrary retries crossing the upgrade are not yet certified. Preserve an encrypted backup of legacy history for operator review. Migration rollback drops the new scope/history fields and therefore loses that metadata; it is not a safe production rollback strategy.

## Host permissions

The dashboard remains opt-in behind its configured web/auth middleware. Define native Laravel gates deliberately:

| Capability | Default gate |
|---|---|
| View current trusted application/tenant | `viewSecurityShield` |
| Review incidents | `manageSecurityIncidents` |
| Export current trusted scope | `exportSecurityIncidents` |
| Assign or clear an administrator | `assignSecurityIncidents` |

The view gate remains configurable through `dashboard.gate`; the other gate names use `dashboard.incident_manage_gate`, `incident_export_gate` and `incident_assign_gate`. Undefined abilities deny access. A view permission does not grant write/export permission. The assignment gate receives the target identifier, including null when clearing it. The host must verify that this is an authorized administrator in the trusted tenant/application; do not treat arbitrary client-supplied tenant IDs as authorization. Assignments use opaque host administrator identifiers, never access tokens or credentials.

## Revision-checked review

Review requests require the displayed `revision`, a valid target status and a resolution annotation of at most 2,000 characters. Concurrent or stale revisions return 409. Legacy `open` and `reviewed` states map to `new` and `under_review`; new records start as `new`. The native service checks allowed transitions between new, under review, confirmed, false positive, resolved and archived. Reopening an archived/resolved record returns it to under review. Notes are scrubbed before persistence. Review mutation, history and administrative audit share one transaction; audit/history failure cannot leave a successful review mutation behind. Audit actors are keyed pseudonyms. Reviewing a false positive does not automatically weaken firewall rules or global policy.

## Remaining scope

Current JSON export is synchronous and bounded to 10,000 rows. Full search, filtered CSV, private asynchronous exports, explicit legacy adoption, archival, automatic retention, additional review UI and operational qualification remain unfinished. Existing coarse view-only integrations must explicitly define new management/export gates and submit revisions. These intentional security prerequisites are not silently bypassed for older callers.


## Search and private exports under verification

The new finding index supports exact incident/rule/correlation search, category/severity/status/score filters, UTC date ranges and allowlisted sorting. An incident matches a date interval when its first/last occurrence range overlaps that interval. All filters retain the trusted application/tenant boundary. CSV and JSON share a field allowlist and an additional redaction pass; raw payload/evidence columns are omitted. CSV cells with formula prefixes are neutralized. Synchronous exports are limited to 10,000 rows, 32 MiB and a generation deadline, prepared privately before audit and response release rather than returning a truncated JSON document.

Private queued exports are opt-in and require Sodium, a private local filesystem and a durable queue connection. The default store supports database, Redis, SQS and Beanstalkd transports, rejects synchronous/discard/deferred queues, and requires database/Redis `retry_after` of at least 120 seconds. Jobs have a 90-second worker timeout, a 120-second database-clock lease and a 45-second build deadline. Configure external broker visibility and worker restart policy accordingly; [Laravel documents the timeout/visibility ordering](https://laravel.com/php/docs/13.x/queues#job-expirations-and-timeouts). Use isolated application queue prefixes so another application's workers cannot consume these jobs. No provider credentials or live SQS/Beanstalkd qualification are claimed.

Admission reserves encrypted size for at most eight application jobs and two per tenant. Every artifact is capped at 100,000 rows and 32 MiB of plaintext; encryption overhead is included in reserved disk bytes. The local vault uses owner-bound authenticated receipts and wrapped per-export keys, never public storage URLs. Every status, download and removal reauthorizes the native export gate and the current trusted tenant and administrator pseudonym. Downloads audit before bytes; an active reader lock prevents removal/pruning. Expiry is one hour. Expired/failed requests retain their capacity until safe removal or pruning. Private export directories must be shared consistently by the workers/web nodes using the same records; otherwise requests fail closed. This is not multi-region storage qualification.

Enable `security.incidents.exports.schedule_prune=true` for the bounded hourly native scheduler task with an overlap mutex, or run `security:incident-exports-prune --force --limit=25 --json`. Use `security:incident-export-build ID --force` for authorized operator recovery of an abandoned job after its lease expires. Host transactions cannot wrap export admission/storage; the default store refuses them instead of allowing hidden rollback of queue admission. Native gate-protected HTML/JSON request/status/download/removal routes are available under the configured dashboard prefix. Retain normal web/auth/CSRF middleware. Browser CSRF qualification remains outstanding.

The previous b8b9be0 scope/history source passed all 36 remote jobs. Current search and export tests include a real persisted database queue job consumed and acknowledged by Laravel's worker. Competing admission/build and SIGKILL lease-recovery fixtures are now required in all four SQL CI jobs. These new source changes have not yet passed their full local/remote verification. After migration, run `security:incidents-reindex --force --limit=100 --json` repeatedly until indexed is zero. It validates and redacts bounded assigned records, audits each rebuild and refuses foreign/unassigned ownership. Invalid records cause a genuine failure requiring operator review. Later occurrences cannot lower indexed score/confidence. Complete archival and remaining incident/product requirements are not closed by this implementation.


Plaintext generation uses an exclusive 0600 POSIX descriptor unlinked before bytes are written, so process death leaves no named generation file. Linux and macOS are supported for this workspace; unsupported platforms fail closed. In-memory CSV formatting is bounded to a row. Invalid package review/filter forms return 422 without storing raw old input in the native session. Exact rule/category/component identifiers use bounded ASCII tokens; direct adapter input is validated. A bounded SQL concurrency retry handles native deadlocks during quota admission, while permanent failures still fail the operation. `tools/verify-local.py --export-concurrency-only` is a diagnostic subset, never a replacement for its default full coverage/integration run.


Generation reads at most 25 records per keyset query inside a repeatable-read snapshot, with the selected supported sort and incident ID tie-breaker. It does not rely on a row cursor to bound memory: [PHP documents that MySQL normally buffers whole results](https://www.php.net/manual/en/mysqlinfo.concepts.buffering.php). PostgreSQL/MySQL and SQLite are the supported snapshot drivers; generation refuses a host transaction. Payload byte limits bound each page. The snapshot is committed before publication/audit and rolled back on generation failure. Wrapping-key provider failures are converted to fixed errors without retaining raw key-bearing exception arguments. Additional scratch space of up to 32 MiB per active generation/reader must be budgeted alongside the encrypted artifact reservation.
