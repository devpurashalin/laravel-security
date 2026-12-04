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
