# Distributed rate limiting implementation work

Current enforcement uses a fixed-window counter for global IP, tenant-scoped request identity and optional endpoint settings. Redis increments and expiration are atomic. This does not establish sliding windows, multiple windows, burst budgets, concurrency permits, bounded global key cardinality or complete session/route-group/provider identities. Those requirements remain open.

The next implementation must preserve native Laravel throttling and isolate limiter state by application and trusted tenant context. Mandatory global budgets cannot be weakened by an endpoint or tenant policy. Endpoint keys must remain stable across policy edits and unrelated settings. Retry information must describe the actual exhausted budget rather than a constant interval.

Planned verification includes atomic multi-worker enforcement, fixed/sliding boundary transitions, bounded cardinality, permit owner checking and expiration after worker death. Cache alternatives must use locks rather than relying on a non-atomic read/increment/write sequence. A missing distributed cache must follow an explicit failure policy; a timeout must not silently replenish exhausted budgets.
