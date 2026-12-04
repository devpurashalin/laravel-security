# Persistent implementation progress

Accepted baseline: 2dd82a7fefa35047536f54c083b9e2553bc2b4de. No stable release or release candidate has been approved.

## Current work

Repository review complete: source, contracts, routes/view, configuration, schema, existing tests, workflows and documentation reviewed against both briefs. Requirement identities and source references are captured in final-requirements.json and FINAL_REQUIREMENT_REGISTER.md. Baseline CI evidence is preserved independently from new verification.

Current stage: security defect regression fixtures, then advanced detection/scoring, persistent firewall, distributed limits and API controls, in the requested execution order. Existing contracts remain the compatibility boundary. External credentials, independent review and suitably provisioned concurrent-load infrastructure are certification blockers, not evidence of passing tests.

## Review findings to resolve

- Cache failures can bypass all inspection before mandatory sensitive-resource checks.
- Emergency disable currently also suppresses incident visibility.
- Tenant policy replacement can weaken global policy.
- Identity correlation uses delimiter concatenation instead of unambiguous tuple encoding.
- Queued incident retries can increase occurrence counts twice.
- Cache-only restrictions and trusted identities disappear after eviction/restart.
- Persistence, export and queue boundaries require consistent redaction and lifecycle tests.

## Verification policy

Before every implementation commit: fresh-cache Pint, zero-error Larastan, applicable regression suites and coverage gate. After verified commits: push without rewriting published history, inspect actual GitHub checks and resolve introduced failures. Preserve the accepted 90% minimum and target 95% meaningful coverage. Record the exact runtime, source revision and distinction between local/remote/certification evidence.

## Verified security boundary work

Four baseline-failing regressions now pass, expanded to 13 boundary/identity/policy cases. Existing ordinary regression assertions are preserved: 112 tests / 272 assertions passed locally, and measured source coverage is 91.73% without opt-in Redis. Idempotent occurrence persistence uses a new additive migration; legacy aggregates are preserved. Emergency mode retains visibility. See enforcement-boundaries.md for operational changes. Remote verification will follow the implementation commit; advanced modules remain in progress.

## First remote hardening result

Commit 4ecc944a90369ac57df7535ba9d32d464b012c1d passed all 28 jobs in GitHub run 47416196480. Coverage job: 113 tests, 380 assertions, zero skips; 92.38% (715/774). The new occurrence migration passed both external database engines. Current uncommitted work extends structural/lexical detection and protocol metadata; its results must not be conflated with that remote run.

## Structured detection verification

Added bounded structural and lexical indicators for NoSQL operator keys, SQL comment evasion, XML external entities, LDAP filters, template internals and PHP code tokens. Protocol checks cover duplicate JSON keys, form normalization collisions, ambiguous lengths, Host policy and malformed encodings. Sensitive resource patterns preserve the public front controller and well-known paths. These are indicators, not exploit confirmation; no payload executes and no XML entity is resolved. Symfony rejects malformed UTF-8 with HTTP 400 before middleware; direct context/detector fixtures additionally verify safe classification.

Local PHP 8.5 regression: 125 tests / 309 assertions passed; source line coverage 91.27% (857/939), excluding opt-in Redis and benchmark suites. Composer strict validation and fresh-cache Pint passed. Larastan completed with zero errors. Remote verification pending at this checkpoint. Both format and lint now clear the Pint cache to prevent cache-dependent local results.

## Structured detection remote result

Commit 0d1ef8876d8602d9026b0d18950418ee9cd37f48 passed all 28 jobs in GitHub run 47419591138. Remote coverage: 126 tests / 417 assertions, 91.80% (862/939). All six compatibility combinations, four database jobs, two Redis jobs, two fresh installations and seven dependency audits passed. This verifies the bounded indicators described above, not a complete exploit-prevention guarantee.

## Contextual scoring work

Scoring now receives constrained endpoint thresholds through an additive ContextualDecisionPolicy extension; existing DecisionPolicy implementations remain supported. Duplicate tuple keys cannot collide and duplicate order cannot downgrade the strongest finding. Per-rule modes/weights are validated; high-confidence immediate findings retain mandatory enforcement in Protect/Strict. Global Monitor/Disabled modes cannot be escalated by rule overrides. Explanations contain contribution metadata, never raw evidence. Post-response inspection records actual observation plus recommended action rather than claiming to have blocked a response already returned. History decay and multi-request correlation remain separate incomplete work.

Scoring local verification: 137 tests / 333 assertions, 91.56% (889/971) source line coverage without opt-in Redis/performance; fresh-cache Pint passed, Larastan zero errors, strict Composer validation passed, locked audit found no vulnerability advisories. Remote verification follows the commit.

## Scoring remote result

Commit afd323e367de950e8db07977b685d97d91e5c92c passed all 28 jobs in GitHub run 47420282615. Coverage: 138 tests / 441 assertions; 92.07% (894/971). No failed jobs.

## Durable firewall local work

Added encrypted database-authoritative rules and atomic audit records, versioned cache snapshots, a refresh barrier, eviction recovery, global-deny precedence, scoped CIDRs and session storage, and bounded legacy imports. Existing management APIs remain compatible. No ordinary warm lookup performs a database query. Apply the additive migration and use a shared lock-capable cache in distributed deployments. See durable-firewall.md for operational requirements and incomplete identity/session integration.

Local verification before final installation-smoke extension: all six requested commands passed, locked audit clean, zero-error Larastan, fresh-cache Pint passed, coverage 92.12% (993/1078) with Redis. Redis: 1 test / 108 assertions. Both fresh framework installations passed. Serial benchmark: median 0.226 ms, p95 0.345 ms, p99 0.825 ms; this is in-process concurrency 1, not load certification. After correcting current-revision locking, PostgreSQL and MySQL each passed 157 ordinary tests / 387 assertions and a dedicated four-process Redis snapshot-eviction test (1 test / 93 assertions). Remote verification pending.

CI now runs the concurrent firewall fixture separately in all four mandatory database jobs with real Redis. It is explicitly excluded from the SQLite coverage job, which continues to measure source coverage including real Redis. This partitions infrastructure tests; concurrency assertions remain required rather than skipped in their dedicated jobs.

Final durable-firewall local verification: the exact `vendor/bin/phpunit --coverage-clover=coverage/clover.xml` command ran with real PostgreSQL, Redis, four-process concurrency and the opt-in benchmark enabled. All 161 tests / 5,695 assertions passed, zero skips; line coverage 92.14% (997/1082). The 90% gate passed. Separately, both MySQL and PostgreSQL passed 158 ordinary tests / 393 assertions and the 93-assertion concurrency fixture. Fresh Laravel 12/13 installations passed encrypted permanent-rule management and snapshot eviction recovery. Locked audit found no advisories, strict Composer validation passed, fresh-cache Pint passed and final Larastan reported zero errors. An unnecessary nullsafe access found during the final analysis run was corrected; no suppression/baseline was added. Final non-Xdebug serial benchmark: median 0.208 ms, p95 0.224 ms, p99 0.262 ms, concurrency 1.

## Aggregation review follow-up

A second aggregation boundary in Registry still used delimiter keys and last-writer wins before invoking the scorer. Added a shared strongest-finding collection for both boundaries, plus a registry regression and rejection of NaN confidence. This closes the upstream downgrade path for built-in and custom decision policies. Distributed-rate-limiting requirements are being tracked separately; the existing fixed-window Redis counter does not establish completion of the full subsystem.

Durable firewall remote result: 96407694113d1a48a06697dd3d0c4a6ea8608853 passed all 28 jobs in GitHub CI 47423011270. Remote coverage: 159 tests / 501 assertions, 92.14% (997/1082), zero skips. All four required database jobs passed their additional concurrent shared-Redis fixture.

Aggregation follow-up local verification: 160 ordinary tests / 396 assertions, 91.63% (996/1087) without Redis/performance; fresh-cache Pint passed and Larastan reported zero errors.
