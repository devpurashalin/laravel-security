# Redis deployment

Configure a named Laravel Redis cache store and set `security.cache_store` to that name. Install phpredis (tested) or a compatible Laravel-supported Redis client. Share the store and prefix across instances of the same application, and isolate unrelated applications. Use authenticated private networking/TLS as supported by your deployment. Give workers the same configuration and clock synchronization.

Redis counters use a single Lua INCR/EXPIRE operation in fixed time buckets; the cache fallback uses Laravel add/increment. A bucket receives its TTL only on initial creation; increment does not extend it. Firewall management uses cache locks to serialize the bounded restriction index. Enforcement reads individual restriction keys, avoiding database reads. Trusted CIDRs are server-side configuration, not forwarding headers.

Cache eviction or restart can lose modes, restrictions, replay reservations, cooldowns and counters. Do not use an evicting/shared development cache as a durable firewall. Monitor capacity and choose explicit fail-open or fail-closed behavior. Webhook verification throws on cache failure; its endpoint must fail closed. The incident queue and log failures are separately isolated from host requests. Redis Cluster/Sentinel failover and network partition behavior have not been verified by the local standalone integration test.
