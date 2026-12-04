# Enforcement boundaries and upgrade behavior

The final hardening work starts from accepted commit 2dd82a7. These controls have explicit regression fixtures; they are not a production-certification claim.

## Policy authority

The published global path policy remains an authorized application override. A custom request/tenant policy resolver may strengthen it, but may not relax its operating mode, method/content allowlists, required JSON fields, numeric maxima, rate/window or threshold constraints. A shorter window is not accepted as a replacement for a stronger global window. Invalid policy modes are control failures. Tenant identity remains host-resolved; it is not inferred from a request header.

Identity HMAC input now encodes a JSON tuple, preserving distinctions between null/empty tenants and delimiters inside user IDs. This intentionally changes cached identity fingerprints from the pre-release baseline. Existing IP restrictions are unaffected; explicit user/token restriction migrations need operational review as durable storage is introduced. Equivalent IPv6 addresses are canonicalized. Invalid oversized/control-character tenant identifiers are rejected rather than silently truncated.

## Failure and emergency behavior

An unavailable cache cannot turn a configured Protect/Strict sensitive-resource denial into an allow. The local sensitive-resource detector is evaluated in the failure path. If its decision is a block, the generic 403 remains; an unavailable mandatory state/policy control otherwise returns 503 in enforcing modes. Explicit global exceptions remain application-owned. The existing open/closed failure setting still controls optional detector failures on otherwise legitimate requests. Exceptions contain no raw input and host execution remains outside package exception handlers.

SECURITY_EMERGENCY_DISABLE now disables enforcement while retaining Monitor inspection and incident visibility. To bypass inspection entirely, use security.enabled=false or Disabled mode. Apply config-cache/worker-restart procedures after environment changes. This corrects the old emergency switch behavior and is a deliberate pre-release operational change.

## Occurrence migration and retries

Run the new migration before selecting the database incident driver. security_incident_occurrences has a tenant-qualified unique event key and an incident foreign key. Aggregate creation, unique occurrence insertion and count updates share a transaction. A retried queue job with the same event ID does not increase counts or dispatch another incident event. A conflicting payload with a reused event ID rolls back its new aggregate rather than leaving a zero-count incident. Historical aggregates are preserved; no synthetic historical occurrences are invented.

New rows contain the same bounded metadata envelope as existing recording. Raw request/response content and arbitrary detector evidence remain excluded. The complete lifecycle, retention, archival and export expansion is tracked separately in the requirement register.
