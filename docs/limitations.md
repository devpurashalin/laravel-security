# Known limitations and remaining risks

The full master implementation request is not complete. This package is a functional pre-release with verified core controls, not a production-ready all-threat protection system. See requirements.md for every major requirement group.

## Detection boundary

Input signatures are heuristics and can both miss obfuscated attacks and flag legitimate search/code text. Body inspection is bounded, not exhaustive; large JSON bodies are not generically parsed. Duplicate scalar query keys are flagged, bracket-array keys are not fully analyzed. Request structures already normalized by PHP may lose distinctions. Sensitive directories such as /app and /config can collide with legitimate business routes and need narrow exceptions. Defaults require tuning on representative application traffic.

Native Laravel authentication, authorization, CSRF, validation and output encoding remain mandatory. BOLA/BFLA, business workflow abuse, invalid/revoked tokens, OTP/reset abuse and GraphQL resource cost need host integration. No heuristic can prove such vulnerabilities from generic HTTP traffic alone. Malware scanning and quarantine require external/local providers; MIME/signature checks are not antivirus.

## Operational boundary

Global middleware runs before route authentication/tenancy. Applications needing user/tenant-dependent controls must supply early trusted resolvers or report events after authentication. Direct web-server/CDN files and volumetric denial of service bypass the application. Ingress body/header limits, sane document root, egress network controls and trusted proxy configuration remain necessary.

Default inspection failure is logged fail-open; configure fail-closed where mandatory and test outages. Persistence, notification and post-response failures preserve host behavior and can lose telemetry. Cache loss removes replay reservations, dynamic restrictions and runtime mode overrides; configured mode/CIDRs are the fallback. A bounded firewall index is operational cache state, not a durable audit log. The accepted central-policy version is durable in the database, but restoring an old database can undo that high-water mark.

Repeated incidents can still consume logs/database/queue capacity. Notification cooldown does not bound incident storage growth. Incident pruning covers only incident rows. Rotate logs and define retention for queues, exports, integrity/audit histories and backups. Shared-IP limits/auto-blocks can affect NAT users. Automatic IP restriction is off by default.

## Verification boundary

Local testing uses PHP 8.5 only. GitHub run 47382706218 verifies PHP 8.3/8.4/8.5 with Laravel 12/13. Live notification providers, real protected egress/TLS/DNS-rebinding scenarios, Octane/Horizon/Sanctum/Passport, Redis Cluster/failover and a real 5,000-concurrent-user workload are unverified. The serial benchmark must not be presented as concurrent server throughput. Coverage percentage does not prove security correctness or feature completeness.

The dashboard and central client implement only the documented subset. Central policies are authenticated and staged; they never automatically change rules. Optional integrations remain off. An independent security review and full release acceptance are required before a production-ready claim.
