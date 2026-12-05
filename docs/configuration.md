# Configuration reference

`config/security.php` is the complete source of defaults. It contains only configuration-cache-safe values. Read environment variables only in configuration files, then run `php artisan config:cache`. Restart Octane/Horizon/queue workers after changing settings. Never put closures or request-specific objects into configuration.

| Setting | Behavior |
|---|---|
| enabled, mode, emergency_disable | Global lifecycle controls. Disabled bypasses detection, headers and recording. |
| middleware | Auto-register global middleware. Set false if manually managing ordering. |
| cache_store, prefix | Laravel cache store (file by default) and unique application namespace. Shared Redis required across instances. |
| failure | `open` logs inspection failures and continues once; `closed` returns 503. Persistence/notification failures always preserve host responses. |
| except | `fnmatch` path bypasses; a bypass also omits headers and response inspection. Use narrowly. |
| limits | Body, inspected bytes, path length, JSON depth, query count, header count/bytes. Larger JSON is not parsed by the generic detector. |
| methods, content_types | Global allowlists. Content-type indicators normally contribute scores. |
| detectors, disabled_rules, weights | Additional DI-resolved detector classes, disabled rule IDs and score multipliers. |
| thresholds | Monitor / limit / block cutoffs, default 25 / 50 / 75. Score is clamped 0–100. |
| policies | Ordered path-pattern maps. Later matches override earlier settings. See API guide. |
| protected | Narrow legitimate exceptions, extra patterns, and sensitive extensions. |
| firewall | Trusted/denied IP or CIDR config, optional auto-block, violation threshold and duration. |
| rate, behaviour | Fixed-window IP and identity request counters and post-response 401/403/404/419 thresholds. |
| uploads | Size/count/type allowlist, ZIP limits and optional UploadScanner binding. |
| response | Headers, overwrite switch and opt-in bounded text disclosure detection. |
| incidents | `log` or `database`, optional queue connection/name and retention. Database mode requires migration. |
| privacy | HMAC IP default, stable HMAC key, recursive sensitive-key redaction. Plain IP storage is explicit. |
| notifications | Enable, mail recipients, webhook targets, minimum score and cooldown. |
| dashboard | Off by default. Prefix, middleware and required Gate. |
| integrity | Relative root directories, excludes and work limits. Commands only. |
| outgoing | Off by default. Exact hostname allow/deny lists, timeout and response size. |
| central | Off by default. Endpoint/token/Ed25519 public key; requires outgoing enable/allowlist. |

Header configuration accepts standard CSP, CSP-Report-Only, HSTS, Permissions-Policy, Referrer-Policy, frame and cache-control headers. Existing values win unless overwrite is enabled. For CSP nonces, let the application generate and set its own header; the package preserves it. HSTS should be set only after HTTPS deployment is verified.

Trusted firewall addresses bypass rate limiting and active restrictions, but do not bypass detectors or sensitive-resource enforcement. Global `except` does bypass all inspection. A `.well-known` exception never applies to ambiguous or traversal paths.

Runtime modes and firewall restrictions are database-authoritative with shared-cache snapshots. See runtime-modes.md and durable-firewall.md for migrations, scopes, bounds, connection and failure semantics. Configure a unique application/prefix and protect the cache. Mode snapshots are authenticated and short-lived; cold/expired mode reads query authority. Set runtime.connection to a central autonomous connection when host transactions or tenant connection changes require it. Database outages plus unavailable snapshots fail closed for unknown modes.
