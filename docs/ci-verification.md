# CI repair and compatibility verification

Date: 4 December 2026 (Asia/Kolkata). This is a follow-up to the initial delivery; it does not expand the package's advertised security capabilities or establish production readiness.

## Original failure and root cause

Run [47379496239](https://github.com/devpurashalin/laravel-security/actions/runs/47379496239), commit `b824d9fa6b834edaebfb7f59deadc08343243b66`, failed all six compatibility jobs at Pint. Later analysis, tests, coverage and artifact steps were skipped because they were in the same sequential job. The database, installation and benchmark jobs independently passed in that original run.

The committed files really contained six formatting defects. Both the local installation and the inspected PHP 8.5/Laravel 13 runner used Pint **1.32.3**. The original workflow performed a broad Composer update, but that runner reported no resolved-version changes; version drift did not explain this incident. There was no committed Pint configuration to differ between operating systems.

Reproduction on the unchanged checkout: `vendor/bin/pint --test` with the pre-existing default temporary cache returned success; the same binary with a new `--cache-file` reported exactly the six CI files. This establishes a cache-sensitive false local pass. The underlying Pint/PHP-CS-Fixer cache defect was not independently diagnosed. The fix does not rely on that cache being correct: a project-owned cache file and an explicit Laravel preset are committed, Pint is pinned to 1.32.3, and `composer lint` removes that file before testing every PHP file. The cache is not committed or restored by Actions. Developers should use `composer lint` for the mandatory full check.

Formatting-only commit `275b5ba` fixes ProtocolDetector, ConfigurationAuditor, DefaultRequestPolicyResolver, SystemDnsResolver, MonitoringTest and EngineTest. PHP token streams, ignoring whitespace/comments, were identical before and after formatting; the regression suite passed. No assertion or detector behavior changed.

## Workflow architecture

Ten independent job responsibilities: strict Composer validation; dependency advisory auditing of the committed lock plus each actual matrix resolution; pinned full-scan Pint; Larastan on both frameworks; six PHP/framework regression combinations; MySQL/PostgreSQL on both frameworks; Redis on both frameworks; fresh Laravel installation on both frameworks; measured source coverage with real Redis; and a serial performance benchmark.

No functional/security job depends on formatting. Matrices use fail-fast false. A final `All required checks` job runs with always() and fails for any failed, cancelled or skipped required responsibility. No continue-on-error, platform-requirement bypass, lowered coverage gate, assertion weakening or warning suppression is used.

JUnit, dependency versions/requirements, resolved Composer manifests/locks and available coverage/audit/install/benchmark artifacts upload with always() even after failures. Missing optional output is handled by checking whether files exist, rather than fabricating a result. The benchmark removes its old committed output before measurement to avoid publishing stale data after a failure.

Official Node 24 releases are pinned by SHA: checkout v7.0.1 (`3d3c42e5aac5ba805825da76410c181273ba90b1`) and upload-artifact v7.0.2 (`cf430e030ddbb5b0abf93d22962f4752f3646cd9`). Their action.yml files were inspected. This addresses the original checkout@v4 Node 20 deprecation warning. setup-php v2 is a composite action.

MySQL uses a dedicated initialized test database/user with authenticated TCP health checks; PostgreSQL has an explicit user/database in initialization and readiness checks. Redis health checks precede real counter/expiry/restriction/concurrent-process tests. These are disposable test services, never production credentials or stores.

PHPUnit 11 deprecates comma-separated group arguments and PHPUnit 12 no longer splits them. The new workflow uses repeated `--exclude-group` flags, with fail-on-skipped for ordinary, integration and coverage jobs. Redis and performance groups run separately; they are not removed from verification. Ordinary regression jobs locally execute 98 tests without skips on PHPUnit 11 and 12.

## Officially supported and dependency-compatible matrix

[Laravel's official support table](https://laravel.com/php/docs/13.x/releases) lists Laravel 12 with PHP 8.2–8.5 and Laravel 13 with PHP 8.3–8.5. This package requires PHP >=8.3. Therefore all six combinations of PHP 8.3/8.4/8.5 and Laravel 12/13 are eligible. No PHP 8.2 combination is advertised by this package.

| Framework | Testbench | PHPUnit | Symfony HTTP/Process selection | Larastan |
|---|---|---|---|---|
| Laravel 12 | 10.x; locally 10.13.0 | 11.5; locally 11.5.58 | 7.4; locally HTTP 7.4.25 / Process 7.4.24 | 3.x; locally 3.16.0 |
| Laravel 13, PHP 8.3 | 11.x | 12.x | Composer selects compatible 7.4, not PHP-8.4-only 8.x | 3.x |
| Laravel 13, PHP 8.4/8.5 | 11.x; locally 11.3.1 | 12.x; locally 12.5.47 | 8.x where compatible; locally 8.2.0 | 3.x; locally 3.16.0 |

Installed source metadata confirms Testbench 10/PHPUnit 11 require PHP >=8.2; Testbench 11/PHPUnit 12 require PHP >=8.3; the selected Symfony 7.4 packages require PHP >=8.2; selected Symfony 8.2 requires PHP >=8.4.1; Larastan 3.16 requires PHP ^8.2 and supports Illuminate 12/13. Actions selects the latest patch of each requested PHP minor. No fake config.platform value or ignore-platform-reqs option is used. Each job runs composer check-platform-reqs and publishes the exact runtime/dependency requirements; this table describes eligibility, with actual run outcomes recorded separately below.

## Local verification

Local runtime: PHP 8.5.13. The six requested commands were executed successfully, with a separate fresh-cache `composer lint` check. Larastan level 5: zero errors. Composer locked audit: no advisories. Coverage: **91.63% (646/705)**, including actual Redis integration. Full suite: 99 passes, one intentional benchmark skip, 351 assertions; benchmark ran separately with 5,101 assertions. Dedicated Redis group: one pass, 108 assertions, including four workers and 1,000 increments. The 90% coverage threshold is unchanged.

Ordinary grouped regression suite: Laravel 13/PHPUnit 12, 98 passes/243 assertions; Laravel 12/PHPUnit 11, 98 passes/245 assertions, neither skipped. Disposable local MySQL and PostgreSQL full suites pass 98 tests with two expected opt-in skips; Redis and benchmark are separately verified. Fresh Laravel 12 and 13 installations pass Composer discovery, repeat installation, migration, config/route caching and actual sensitive/normal HTTP smoke checks. Serial benchmark values are in benchmark.json; they do not establish concurrent server capacity.

PHP 8.3 and 8.4 are not installed locally. Their actual execution evidence must come from the GitHub run; dependency resolution alone is not a compatibility pass. Local PHPStan required an unsandboxed local worker socket, then the exact composer analyse command succeeded without a source/configuration workaround.

## GitHub Actions verification

The repaired workflow has not yet been pushed at the time of this commit. Results will be recorded after the requested push and run inspection. This is an explicit separation between completed local verification and pending remote execution.

## Remaining production-readiness gaps

CI checks do not implement missing security features or qualify a production deployment. The advanced dashboard, threat/risk/rule management, durable firewall/audit history, complete authentication/GraphQL/idempotency integrations, live provider/network verification, notification batching, central incident/metric synchronization and independent security/load review remain as recorded in requirements.md and limitations.md. No public release is authorized by this task.
