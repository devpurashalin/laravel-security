<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\Clock;
use DevpuraShalin\Security\Contracts\DnsResolver;
use DevpuraShalin\Security\Data\ResolvedDestination;
use DevpuraShalin\Security\Exceptions\OutgoingRequestFailed;
use DevpuraShalin\Security\Http\HttpMetrics;
use DevpuraShalin\Security\Http\SafeHttpClient;
use DevpuraShalin\Security\Services\OperationalReporter;
use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Services\State;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\Repository;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;

final class OutgoingMetricsTest extends TestCase
{
    public function test_optional_metrics_aggregate_only_fingerprints_and_safe_outcomes(): void
    {
        config(['security.outgoing.enabled' => true, 'security.outgoing.metrics.enabled' => true, 'security.outgoing.allow' => ['example.com']]);
        Http::fakeSequence()->push('private-body', 200)->push('private-error-body', 500);
        $client = new SafeHttpClient(new class implements DnsResolver
        {
            public function resolve(string $host): array
            {
                return ['93.184.216.34'];
            }
        });
        $client->get('https://example.com/private-path?token=private-query');
        try {
            $client->get('https://example.com/private-path?token=private-query');
            self::fail('Server errors must remain real failures.');
        } catch (OutgoingRequestFailed) {
            $rows = app(HttpMetrics::class)->snapshot();
            self::assertCount(1, $rows);
            $row = reset($rows);
            self::assertSame(2, $row['count']);
            self::assertSame(['success' => 1, 'server_error' => 1], $row['outcomes']);
            $stored = json_encode($rows, JSON_THROW_ON_ERROR);
            foreach (['example.com', 'private-path', 'private-query', 'private-body', 'private-error-body'] as $secret) {
                self::assertStringNotContainsString($secret, $stored);
            }
        }
    }

    public function test_metric_destination_capacity_and_hour_rollover_are_bounded(): void
    {
        config(['security.outgoing.metrics.enabled' => true]);
        $clock = new class implements Clock
        {
            public int $now = 2000000000;

            public function timestamp(): int
            {
                return $this->now;
            }
        };
        app()->instance(Clock::class, $clock);
        Log::spy();
        $metrics = app(HttpMetrics::class);
        for ($index = 0; $index < 257; $index++) {
            $host = 'site-'.$index.'.example';
            $metrics->record(new ResolvedDestination('https://'.$host, $host, 443, '93.184.216.34'), 'success', 2);
        }
        self::assertCount(256, $metrics->snapshot());
        Log::shouldHaveReceived('error')->once();
        $clock->now += 3600;
        self::assertSame([], $metrics->snapshot());
        $metrics->record(new ResolvedDestination('https://new.example', 'new.example', 443, '93.184.216.34'), 'transport_error', 3);
        self::assertCount(1, $metrics->snapshot());
    }

    public function test_optional_metric_outage_does_not_replace_a_successful_remote_response(): void
    {
        config(['security.outgoing.enabled' => true, 'security.outgoing.allow' => ['example.com'], 'security.outgoing.metrics.enabled' => true]);
        Http::fake(['example.com/*' => Http::response('real-success')]);
        app('cache')->extend('failed_metric_reads', fn () => new Repository(new class extends ArrayStore
        {
            public function get($key)
            {
                throw new \RuntimeException('private-cache-error');
            }
        }));
        config(['cache.stores.failed_metric_reads' => ['driver' => 'failed_metric_reads'], 'security.cache_store' => 'failed_metric_reads']);
        Log::spy();
        $client = new SafeHttpClient(new class implements DnsResolver
        {
            public function resolve(string $host): array
            {
                return ['93.184.216.34'];
            }
        });
        self::assertSame('real-success', $client->get('https://example.com/test')->body());
        Log::shouldHaveReceived('error')->with('Security Shield operational fault', ['code' => 'outgoing.metrics_unavailable', 'exception' => \RuntimeException::class])->once();
    }

    public function test_logging_outage_uses_redacted_independent_fallback_and_exposes_worker_health(): void
    {
        $file = tempnam(sys_get_temp_dir(), 'shield-operational-');
        $previous = ini_get('error_log');
        ini_set('error_log', $file);
        Log::shouldReceive('error')->once()->andThrow(new \RuntimeException('private-log-message'));
        try {
            $reporter = app(OperationalReporter::class);
            $reporter->error('outgoing.metrics_unavailable', new \RuntimeException('private-token-and-body'));
            self::assertSame(['logging_failures' => 1, 'visibility_lost' => false, 'coalesced_faults' => 0], $reporter->status());
            $logged = file_get_contents($file);
            self::assertStringContainsString('logging_unavailable', $logged);
            self::assertStringNotContainsString('private-log-message', $logged);
            self::assertStringNotContainsString('private-token-and-body', $logged);
        } finally {
            ini_set('error_log', $previous);
            unlink($file);
        }
    }

    public function test_malformed_cached_metrics_cannot_be_returned_as_trusted_monitoring_data(): void
    {
        $key = app(State::class)->key('http.metrics:'.app(Redactor::class)->fingerprint((string) config('security.application')));
        app('cache')->store('array')->put($key, ['untrusted' => ['bucket' => intdiv(time(), 3600), 'payload' => 'private-value']], 60);
        $this->expectException(\RuntimeException::class);
        app(HttpMetrics::class)->snapshot();
    }

    public function test_repeated_optional_faults_cannot_flood_the_host_logger(): void
    {
        Log::spy();
        $reporter = app(OperationalReporter::class);
        for ($index = 0; $index < 100; $index++) {
            $reporter->error('outgoing.metrics_unavailable', new \RuntimeException('private-'.$index));
        }
        Log::shouldHaveReceived('error')->once();
        self::assertSame(99, $reporter->status()['coalesced_faults']);
    }
}
