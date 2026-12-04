# Performance and measurement

See [benchmark.json](benchmark.json) for measured local values. Reproduce with `XDEBUG_MODE=off SHIELD_BENCHMARK=1 vendor/bin/phpunit --filter BenchmarkTest`. The test warms up 100 requests then measures 5,000 serial in-process middleware invocations with array cache, no incidents and a trivial host response. Request construction, network, database writes, Redis, queue work and a real host application are excluded. Reported requests/second is the reciprocal of measured middleware time, not server throughput.

This is a microbenchmark, not proof of production P95/P99 or 5,000 concurrent users. No concurrent HTTP load test was performed. Peak memory includes PHPUnit/Testbench; memory growth includes cache entries and test bookkeeping. Compare results on your actual application/infrastructure with clean requests, malicious bursts, upload traffic, response inspection, cache outages and queue saturation.

Inspection bounds input and regex subjects. Protocol size checks read at most body_bytes+1. Generic JSON parsing only covers sufficiently small bodies. Header material has already been parsed by the server/PHP; enforce ingress header and body limits too. Default clean requests require cache operations but no incident database access and no external HTTP. Optional synchronous incident mode can add logging/database latency. Configure persistent queues for production incident bursts.

Fixed-window identity counters and distinct attacking identities can still create high cache cardinality. Scale/cap at the edge. Logging every malicious request can consume storage; central cooldown only limits notifications. Plan log rotation, bounded queues, retention, backpressure and edge suppression. The package is not a volumetric DDoS control.
