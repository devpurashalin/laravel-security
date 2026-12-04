<?php

namespace DevpuraShalin\Security\Tests\Performance;

use DevpuraShalin\Security\Middleware\InspectRequest;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Http\Request;
use PHPUnit\Framework\Attributes\Group;

#[Group('performance')]
final class BenchmarkTest extends TestCase
{
    public function test_bounded_ordinary_request_overhead(): void
    {
        if (! getenv('SHIELD_BENCHMARK')) {
            self::markTestSkipped('Opt-in benchmark: set SHIELD_BENCHMARK=1.');
        }
        config(['security.rate.ip_attempts' => 100000, 'security.rate.attempts' => 100000, 'security.incidents.driver' => 'log']);
        $middleware = app(InspectRequest::class);
        $times = [];
        $before = memory_get_usage(true);
        for ($i = 0; $i < 5100; $i++) {
            $request = Request::create('/api/products?q=hello', 'GET');
            $start = hrtime(true);
            $response = $middleware->handle($request, fn () => response('ok'));
            $ms = (hrtime(true) - $start) / 1e6;
            if ($i >= 100) {
                $times[] = $ms;
            } self::assertSame(200, $response->getStatusCode());
        }
        sort($times);
        $result = ['php' => PHP_VERSION, 'framework' => app()->version(), 'iterations' => count($times), 'concurrency' => 1, 'cache' => 'array', 'median_ms' => $times[2500], 'p95_ms' => $times[4750], 'p99_ms' => $times[4950], 'requests_per_second' => 5000 / (array_sum($times) / 1000), 'memory_growth_bytes' => memory_get_usage(true) - $before, 'peak_memory_bytes' => memory_get_peak_usage(true), 'scope' => 'In-process middleware only; request construction, network, database persistence, Redis and real application work excluded.'];
        file_put_contents(__DIR__.'/../../docs/benchmark.json', json_encode($result, JSON_PRETTY_PRINT)."\n");
        self::assertCount(5000, $times);
    }
}
