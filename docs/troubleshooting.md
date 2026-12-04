# Troubleshooting

- Commands missing: inspect Composer discovery settings, run `composer dump-autoload` and `php artisan package:discover`; ensure the provider was not excluded.
- Config changes ineffective: clear/rebuild Laravel config cache and restart long-lived workers. Check `security:status` for runtime cache override. `security:cache-clear --force` removes only that override.
- No blocking: Monitor is the install default. Check emergency disable, path bypasses, trusted IPs, thresholds, disabled rules and any mode override.
- No incidents in UI: logging is the default store. Configure database mode, migrate, verify queue workers if queued, and ensure trusted tenant resolution matches the incident tenant.
- Dashboard 403: define and authorize the configured Gate. Authentication alone is insufficient. Do not remove authorization to resolve the error.
- Unexpected 429: inspect global/endpoint rate policies and existing host throttles. Shared NAT clients can share a bucket. Fixed-window boundaries permit short bursts.
- Inspection failure: check safe exception-class log entries and `security:health`. Privacy HMAC key, cache availability, unsupported cache lock provider, detector exceptions or malformed configuration may be involved. Select failure policy explicitly.
- Missing email/webhook: check enable/minimum score, cooldown, recipient/target configuration, queue connection/workers and failed jobs. Webhooks also require outgoing enable and exact hostname allowlist.
- Composer audit failed: confirm Composer is installed in the scheduled runtime, composer.lock exists and advisory sources are reachable. A failed audit is not a clean dependency result.
- Direct .env download still possible: Laravel is being bypassed. Fix document root, origin aliases, CDN and web server denial rules immediately; middleware cannot protect direct file serving.
