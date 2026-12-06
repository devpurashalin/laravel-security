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
