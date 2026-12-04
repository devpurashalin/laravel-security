# Optional centralized protocol v1

No SaaS is included. All centralized behavior defaults off. Enable central and outgoing settings, allowlist the exact HTTPS hostname, provision an authentication token and base64 Ed25519 public key. Use a trusted queue/scheduler to dispatch `Jobs\SyncCentral`; no ordinary request calls the service.

The job POSTs `/v1/health` with `{application, protocol:1, mode}` and an Authorization bearer header. It sends no request bodies, user/tenant identifiers, IPs or incident payloads. Transport uses SafeHttpClient. Retries use 30/120/600 seconds. Local inspection does not depend on connectivity.

Optional response: `{"payload":"<exact JSON string>","signature":"<base64 detached Ed25519 signature>"}`. The signature covers exact payload bytes. Accepted payload keys: `application` (must match local configuration), integer `version`, integer Unix `expires` (future), and `disabled_rules` (at most 100 bounded rule identifiers). Unknown keys, expired policies, invalid signatures and replay/rollback versions are rejected. Input is limited to 64 KiB and shallow JSON.

A durable `security_policy_versions` row advances using an atomic conditional update; Redis loss cannot reset the high-water version. Accepted policy data is cached as `central:pending` until expiry for administrator review. **No remote policy is automatically applied or executed.** A host integration must explicitly review/apply allowed local configuration changes. This is deliberately a limited integration, not the full requested incident/metric synchronization and remote policy-management platform. Back up the version table; database rollback can also roll back its high-water mark.

Tests use a local fake HTTP service and real signature generation to verify minimal transport payload, staging, authenticity and replay checks. No real external platform has been contacted or provisioned.
