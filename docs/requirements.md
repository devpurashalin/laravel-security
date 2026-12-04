# Master-brief acceptance ledger

CI follow-up: [formatting root cause, compatibility requirements and current local/GitHub evidence](ci-verification.md). The repair changes verification architecture, not the unimplemented product scope.

Status is assessed against the full request, not merely the presence of a directory or class. “Verified” refers to local tests, not independent certification. No unimplemented capability is advertised as supported.

| Brief section | Classification | Evidence and remaining scope |
|---|---|---|
| 1 Product objective | Partially implemented | Installable standalone Composer package exists; complete production-security framework acceptance is not met. |
| 2 Execution | Implemented and verified | Empty repository analyzed, official references reviewed, actual implementation and tests delivered. |
| 3 Technology | Implemented but not fully verified | PHP 8.5 with Laravel 12/13 verified; CI defines PHP 8.3/8.4/8.5. Real Octane, Horizon, Sanctum and Passport matrices not run. |
| 4 Architecture | Partially implemented | DI contracts, provider, detectors, decisions, persistence, queues, HTTP, operational services; dedicated identity/context enrichment/intelligence provider contracts remain absent. |
| 5 Global middleware | Implemented but not fully verified | Fresh-host undefined/sensitive and normal route smoke tests, pre/post inspection, duplicate guard and failure tests. Full host-specific Inertia/Livewire/webhook/client combinations not exercised. |
| 6 Sensitive resources | Partially implemented; requires infrastructure configuration | Normalization, protected names/directories/extensions, immediate block and well-known exceptions tested. Deployment guidance provided. No access-log ingestion or exhaustive exposure/permissions audit. |
| 7 Threat engine | Partially implemented | SQL/XSS/command/traversal/inclusion/template/deserialization indicators plus HTTP/JSON/upload/response controls tested. Complete RCE/parser/encoding/scanner/credential-stuffing detection is absent. Host authorization/workflow violations require integration. |
| 8 API security | Partially implemented; requires third-party integration | Global/endpoint rates, method/content/size/JSON/pagination policies, failure counters, webhook verifier. Full JSON Schema, GraphQL cost, token revocation/OTP, API-version adapter suites and idempotency storage are absent. |
| 9 Outgoing HTTP | Implemented but not fully verified | Explicit allowlisted HTTPS wrapper, reserved IP denial, DNS pinning, no redirects, size/timeout/TLS options tested with fake transport. No global HTTP interception, live TLS validation suite or external failure aggregation. |
| 10 Scoring | Partially implemented | 0–100 confidence/weights, duplicate suppression, thresholds and explicit block. No general historical score decay, detector-specific operating modes or endpoint-specific score thresholds. |
| 11 Modes | Partially implemented | Disabled/Monitor/Protect/Strict and path mode overrides tested. Strict uses Protect base rules plus explicitly configured policies; detector/group-specific mode overrides absent. |
| 12 Firewall | Partially implemented | IPv4/IPv6/CIDR, trust, expiring/manual/permanent cache restrictions, token/user scope, bounded locked index and opt-in auto-block. No durable restriction history or tiered escalation schedules. Cache loss removes dynamic entries. |
| 13 Rate limiting | Partially implemented | Atomic Redis Lua counters, IP/identity and endpoint fixed windows, 429/Retry-After, four-worker increment test. No general multi-window registration API, session/group/provider dimensions or concurrency semaphore. |
| 14 Uploads | Partially implemented; requires third-party integration | Count/size/extensions/server MIME/selected signatures/ZIP metadata and scanner contract. No built-in antivirus, quarantine store, complete document sanitization or full image parser. |
| 15 Responses | Implemented but not fully verified | Configurable preserving headers and opt-in bounded text disclosure heuristics tested. Application owns CSP nonce generation, TLS deployment and sensitive-route cache policy. |
| 16 Incidents | Partially implemented | Privacy-safe logging/DB aggregation, queues, retention command, dashboard JSON export. No occurrence store, archival/CSV, durable firewall/rule history, audit/integrity retention or normal-traffic sampling API. |
| 17 Notifications | Partially implemented; requires third-party integration | Queued mail and generic/Slack/legacy-Teams/Discord/Telegram payload adapters, cooldown and retries tested locally. No live delivery, batching or full per-tenant routing policies. |
| 18 Dashboard | Partially implemented | Gate/auth/CSRF, escaping, score/status filters, pagination, details, review/audit and tenant JSON export. Requested overview charts, firewall/rule management, health panel, date/category search and CSV absent. |
| 19 Integrity | Partially implemented | Approved SHA-256 baseline, additions/modifications/deletions, excludes, limits/history and CLI tested. Scheduling is host-configured; dedicated integrity notifications are absent. |
| 20 Dependency monitoring | Partially implemented | Composer audit and bounded process adapter, advisory parsing, command and actual package audit. No durable audit history, package inventory UI or advisory notification/deduplication scheduler. |
| 21 Configuration audit | Partially implemented; requires infrastructure configuration | Debug/key/URL/cookies/queue/public sentinel/mode and unverifiable-infrastructure findings. Full CORS/proxy/permissions/database exposure/Redis/header/configuration audits are not implemented. |
| 22 Commands | Implemented but not fully verified | All 22 requested command names have working operations; rules is read-only and cache-clear removes only mode override. Installation and representative sensitive/error paths tested. Full exhaustive option matrix absent. |
| 23 Configuration | Partially implemented | Published cache-safe defaults for implemented features; no settings pretending to implement absent modules. Broad original configuration scope exceeds this package version. |
| 24 Extensions | Partially implemented | Detector, decision, policy/tenant, store, scanner, DNS/process contracts, facade, event and application reporter. Dedicated identity, IP intelligence and idempotency contracts absent. |
| 25 Tenancy | Partially implemented | Trusted tenant contract, scoped identity/incidents/dashboard/restrictions/policy resolver tested. Per-tenant notifications/metrics UI and tenancy-framework compatibility absent. |
| 26 Central client | Partially implemented | Optional queued minimal health, authenticated protected HTTP, signed expiring monotonic policies staged for review, local simulated service tests. No incident/metric synchronization or automatic remote enforcement. |
| 27 Performance | Partially implemented | No clean-request DB/external HTTP, bounded inspection, atomic counters, serial benchmark measured. No 5,000-concurrent-user HTTP load, queue saturation or distributed failover campaign. |
| 28 Package security | Implemented but not fully verified | Self-review and regression fixes documented; no independent penetration test or external audit. No production-readiness assertion. |
| 29 Testing | Partially implemented | Testbench unit/feature/security, real Redis and three local DB engines, coverage and two framework versions. Remaining compatibility and failure/load suites are recorded as gaps. |
| 30 CI and release | Implemented but not fully verified | Independent workflows/checks cover compatibility, DB, Redis, install, coverage, style, analysis, audit and archive review. The original run failed on formatting; local repair verification passes and the repaired GitHub execution is pending at this commit. No public release. |
| 31 DX and deployment | Partially implemented; requires infrastructure configuration | Fresh-host discovery/install/publish/migrate/cache/smoke verification and deployment/API/extension/privacy/operations documentation. Full production deployment qualification remains. |
| 32 Disclosure | Implemented and verified | SECURITY, README, references, limitations, operational boundaries and acceptance ledger exist. |
| 33 Sequence | Partially implemented | Functional implementation delivered across all feasible local subsystems; original full feature sequence/acceptance remains incomplete. |
| 34 Acceptance | Partially implemented | Core install/enforce/privacy/distributed/operations tests pass locally. Full scope and required infrastructure/framework/provider/load evidence are incomplete. |
| 35 Delivery | Implemented and verified | Delivery report provides architecture, evidence, limits, risks and release verdict with this classification ledger. |

This is an explicit acceptance gap record. Missing features are not hidden behind placeholder methods, simulated production services, disabled UI buttons or TODO implementations.
