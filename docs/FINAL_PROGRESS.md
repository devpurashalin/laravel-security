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
