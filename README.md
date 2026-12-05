# Laravel Security Shield

Application security monitoring and configurable enforcement for Laravel 12 and 13. Composer package: `devpurashalin/laravel-security`. 64-bit PHP 8.3 or newer, subject to framework and dependency constraints. MIT, Shalin Devpura.

**Pre-release implementation. Not production-ready against the full master brief.** See [delivery report](docs/delivery-report.md), [requirements status](docs/requirements.md) and [limitations](docs/limitations.md). This package does not guarantee protection from all attacks.

## Install

Once available through your configured Composer repository:

```sh
composer require devpurashalin/laravel-security
php artisan security:install
php artisan migrate
```

No release has been published. For development, configure a Composer path repository pointing to this checkout and require `devpurashalin/laravel-security:@dev`.

Auto-discovery registers the provider and global middleware. Installation publishes configuration and migrations without modifying application source or server configuration. Repeating it preserves published files. **Monitor is the default**: suspicious requests are recorded but remain eligible for application handling. Logging is the default incident store; security counters use the file cache by default. The dashboard, external notifications, outgoing wrapper and centralized client are off.

Set a unique `APP_KEY` or `security.privacy.key`. Select a shared, lock-capable cache (Redis recommended) before distributed deployment. Use a distinct `security.prefix` per application. Review [deployment](docs/deployment.md) before changing modes.

## Operating modes

```sh
php artisan security:status --json
php artisan security:mode protect --force
php artisan security:mode monitor --force
php artisan security:disable --force
```

[Runtime mode overrides](docs/runtime-modes.md) are database-authoritative, versioned and audited, with short-lived authenticated shared-cache snapshots. Run migrations before upgrading. Cache loss cannot silently restore Monitor. `SECURITY_EMERGENCY_DISABLE=true` disables enforcement while retaining Monitor visibility; rebuild configuration cache and restart long-lived workers after changing configuration. Strict has the same base thresholds as Protect; supply explicit path policies for additional restrictions.

## Implemented controls

- Bounded request context, trusted-proxy-aware IP resolution, duplicate-inspection guard.
- Dedicated sensitive-resource detection, bounded heuristic input detectors, HTTP size/method/header/JSON/parameter checks.
- Score deduplication, confidence and rule weighting, explicit sensitive-resource blocking in enforcing modes.
- Fixed-window counters, configurable endpoint policies, IP/CIDR firewall, temporary/permanent/manual restrictions, opt-in temporary escalation.
- [Bounded file inspection and private quarantine](docs/file-security.md): streamed bytes, names/MIME/signatures, native image decoding, actual ZIP decompression limits, optional local ClamAV and authorized encrypted storage. Conservative static PDF inspection requires Linux and an explicitly pinned, patched native tool; see the deployment prerequisites.
- Response headers that preserve existing values; opt-in bounded text disclosure checks.
- Sanitized incident logging or database aggregation; queued persistence and notifications; email and webhook adapters.
- Optional Gate-protected Blade incident dashboard with tenant-scoped list, review and JSON export.
- Configuration audit, approved integrity baselines, scheduled scan commands and Composer advisory auditing.
- Optional [guarded outgoing HTTP client](docs/outgoing-http.md) with exact destination policies, bounded DNS, destination pinning, mandatory TLS verification, safe opt-in redirects, bounded streaming and private failure metrics. Native host HTTP behavior is preserved.
- Webhook HMAC verification and replay protection. Signed remote-policy verification and health synchronization are opt-in; policies are staged for review.

Heuristics identify indicators. They do not replace parameterized queries, escaping, Laravel authentication/authorization, CSRF, validation, storage isolation or infrastructure controls. Files directly served by a web server never enter Laravel middleware.

## Configure

Published settings are in `config/security.php`. See [configuration](docs/configuration.md), [API security](docs/api-security.md), [extensions](docs/extensions.md), [privacy and incidents](docs/incidents.md), [multi-tenancy](docs/multi-tenancy.md), [dashboard](docs/dashboard.md), [operations](docs/operations.md), [central protocol](docs/central-protocol.md), [performance](docs/performance.md), and [security review](docs/security-review.md).

## Develop

```sh
composer install
composer test
composer analyse
composer lint
XDEBUG_MODE=coverage vendor/bin/phpunit --coverage-text
SHIELD_REDIS_HOST=127.0.0.1 vendor/bin/phpunit --filter RedisTest
XDEBUG_MODE=off SHIELD_BENCHMARK=1 vendor/bin/phpunit --filter BenchmarkTest
```

The Redis integration and benchmark intentionally require explicit environment opt-in. [CI](.github/workflows/ci.yml) covers framework/PHP and database combinations, with a disposable installation check. [The repaired CI run](https://github.com/devpurashalin/laravel-security/actions/runs/47382706218) passed all 28 jobs; [verification details](docs/ci-verification.md) distinguish local and GitHub results.
