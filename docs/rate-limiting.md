# Rate limits and concurrency permits

The package requires 64-bit PHP for millisecond timestamps and shard arithmetic. Composer enforces `php-64bit`; no platform requirement is ignored or emulated. See the [Composer platform dependency documentation](https://getcomposer.org/doc/articles/composer-platform-dependencies.md).

Rate controls run independently of Laravel's native throttle middleware. Normal HTTP 429 responses and native throttle headers are preserved. Package rate-only denials return 429 with a Retry-After computed from the exhausted windows or permits. Monitor records findings and continues; Protect/Strict enforce decisions. Trusted IPs do not bypass mandatory budgets. Trust still suppresses automatic restrictions, and automatic restrictions remain within the resolved trusted tenant.

The required global IP budget and tenant-scoped request-identity budget run first. Their default fixed windows remain configured by `security.rate.ip_attempts`, `attempts` and `window`. Replace their window arrays with `ip_windows` and `windows` when needed. Each budget accepts at most four simultaneous fixed or exact sliding windows. Fixed windows align with server time; sliding windows retain bounded admission timestamps. Denied attempts do not consume additional windows within that same budget. Separate identity budgets execute independently and can count an attempt subsequently denied by another budget.

```php
'rate' => [
    'enabled' => true,
    'ip_attempts' => 300,
    'attempts' => 120,
    'window' => 60,
    'windows' => [
        ['algorithm' => 'sliding', 'seconds' => 60, 'limit' => 120],
        ['algorithm' => 'fixed', 'seconds' => 1, 'limit' => 10],
    ],
    'profiles' => [
        'authentication' => [
            'path' => '/login',
            'methods' => ['POST'],
            'scope' => 'ip',
            'windows' => [['algorithm' => 'sliding', 'seconds' => 300, 'limit' => 10]],
        ],
        'tenant' => [
            'path' => '/api/*',
            'scope' => 'tenant',
            'missing' => 'deny',
            'windows' => [['algorithm' => 'fixed', 'seconds' => 60, 'limit' => 1000]],
        ],
    ],
    'subjects_per_shard' => 256,
    'max_events' => 1024,
],
'policies' => [
    '/api/reports/*' => [
        'rate' => 20,
        'window' => 60,
        'concurrency' => 2,
        'lease_seconds' => 120,
    ],
],
```

The second window provides a burst budget. A matched endpoint policy shares its stable pattern key across paths and unrelated configuration changes. Additional windows cannot replace its required fixed budget. Tenant overrides cannot increase a required limit, remove a global window, disable global concurrency or shorten its lease. An explicitly disabled optional concurrency setting of zero remains valid. There are at most thirteen additional named profiles, sixteen budgets total, and four windows per budget including an endpoint's fixed window.

Profiles support global, IP, request identity, tenant, user, bearer-token fingerprint and already-started session fingerprint scopes. `global: true` aggregates that profile across tenants. A custom `RateIdentityResolver` can supply an authenticated webhook-provider or application-defined identity. Missing identities default to an IP fallback; `missing: deny` rejects required identity resolution with 503, while `missing: skip` explicitly skips an optional profile. These choices must match the host's authentication order. The global middleware does not start sessions or run route authentication. Full Sanctum/Passport/session and long-worker qualification remains incomplete; do not infer it from resolver unit tests.

`RateLimiter` is a separate extension contract. `consume` returns allowed/remaining/retry information and an opaque lease when concurrency is enabled. `release` removes only that owner's permit. `renew` extends a still-live permit and cannot resurrect an expired one. Middleware releases all acquired permits on normal responses, security rejection and host exceptions. Release failures are logged explicitly and leases expire. Set lease duration longer than the enforced host request timeout. A lease cannot stop a live handler that exceeds its deadline. Streaming response lifetime and automated renewal during a blocking handler are not certified; do not use the default request-handler permit as a streamed-byte lifetime guarantee.

Redis executes each budget's windows and permit acquisition in one Lua operation using Redis server time. Keys for that operation share a cluster hash tag, but an actual Redis Cluster deployment has not been qualified. Configure dedicated capacity, a noeviction policy and monitoring. Selective eviction or manual deletion resets ephemeral counters; this limiter is not a durable billing ledger. Predis compatibility has not yet been exercised; verified Redis tests use phpredis.

Identity admission is bounded to 64 shards, each containing at most `subjects_per_shard` active subjects. Capacity exhaustion rejects new subjects rather than evicting active ones. At defaults there are at most 16,384 active budget/counter subjects per application namespace; this is a state bound, not a supported user count. Every request may consume several subjects. Dynamic behaviour counters share this admission registry. Sliding logs are capped by `max_events`; fixed counters occupy constant space. Global capacity, tenant fairness, memory and noisy-client behavior require workload-specific calibration. Arbitrarily increasing these values is not a capacity certification.

A lock-capable Laravel cache is supported for smaller installations. The file backend was exercised with four processes sharing a directory: exactly thirteen requests were admitted to a thirteen-request sliding budget, and forty concurrent counter increments were preserved. Array cache is process-local and unsuitable for distributed enforcement. File cache requires reliable shared locking; its bounded shard maps may cost significantly more than Redis at high occupancy. Synchronize host clocks and enforce request deadlines. Backward clock movement does not replenish an already observed fixed bucket.

Window periods range from one second to one day. Sliding limits cannot exceed the configured event bound (maximum 4,096); fixed limits are bounded to one billion. Permits are limited to 1,024 per budget with lifetimes from one second through one hour. Invalid policy and mandatory limiter failures return 503 in Protect/Strict even when optional detector failures are configured open. Schema/configuration health checks and deployment-specific calibration remain separate work.

Verification includes deterministic window boundaries, simultaneous consumption, owner checking, actual SIGKILL recovery, four-process Redis enforcement, bounded Redis key admission, concurrent file-cache enforcement, global policy floors and native Laravel throttle coexistence. These tests do not establish 5,000-user capacity or independent security certification.

Mandatory built-in detector failures are distinguished from optional extension faults. An optional failure cannot discard other findings or skip rate budgets. If trusted tenant/user resolution fails, metadata-only fallback retains published global path policy and explicitly marks unavailable context. Cached effective Protect/Strict observations remain enforced during fallback. Cached runtime mode overrides are not durable across cache loss; durable runtime policy storage remains incomplete.
