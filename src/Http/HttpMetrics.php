<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Http;

use DevpuraShalin\Security\Contracts\Clock;
use DevpuraShalin\Security\Data\ResolvedDestination;
use DevpuraShalin\Security\Services\OperationalReporter;
use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Services\State;
use Illuminate\Contracts\Cache\LockProvider;

/** One bounded cache snapshot; no URLs, paths, headers, bodies or tenant/request objects. */
final class HttpMetrics
{
    private const OUTCOMES = ['success', 'redirect', 'client_error', 'server_error', 'transport_error', 'policy_error'];

    public function __construct(private State $state, private Redactor $redactor, private OperationalReporter $reporter, private Clock $clock) {}

    public function record(#[\SensitiveParameter] ?ResolvedDestination $destination, string $outcome, float $milliseconds): void
    {
        if (! config('security.outgoing.metrics.enabled')) {
            return;
        }
        try {
            if (! in_array($outcome, self::OUTCOMES, true) || ! is_finite($milliseconds)) {
                throw new \InvalidArgumentException('Invalid HTTP metric.');
            }
            $key = $this->key();
            $cache = $this->state->cache();
            $store = $cache->getStore();
            if (! $store instanceof LockProvider) {
                throw new \RuntimeException('HTTP metrics require a lock-capable cache.');
            }
            $recorded = $store->lock($key.':lock', 5)->get(function () use ($cache, $key, $destination, $outcome, $milliseconds): bool {
                $bucket = intdiv($this->clock->timestamp(), 3600);
                $data = $this->validate($cache->get($key, []));
                $data = array_filter($data, fn ($row) => is_array($row) && ($row['bucket'] ?? null) === $bucket);
                $id = $this->redactor->fingerprint($destination === null ? 'http:denied' : 'http:'.$destination->host.':'.$destination->port);
                if (! isset($data[$id]) && count($data) >= 256) {
                    throw new \RuntimeException('HTTP metric destination capacity reached.');
                }
                $row = $data[$id] ?? ['bucket' => $bucket, 'count' => 0, 'latency_total_ms' => 0, 'outcomes' => []];
                $row['count'] = min(1000000000, $row['count'] + 1);
                $row['latency_total_ms'] = min(1000000000000000, $row['latency_total_ms'] + (int) max(0, min(120000, round($milliseconds))));
                $row['outcomes'][$outcome] = min(1000000000, ($row['outcomes'][$outcome] ?? 0) + 1);
                $data[$id] = $row;
                if (! $cache->put($key, $data, 3601)) {
                    throw new \RuntimeException('HTTP metric persistence failed.');
                }

                return true;
            });
            if ($recorded !== true) {
                throw new \RuntimeException('HTTP metric lock is busy; observation was not recorded.');
            }
        } catch (\Throwable $error) {
            $this->reporter->error('outgoing.metrics_unavailable', $error);
        }
    }

    public function snapshot(): array
    {
        $rows = $this->validate($this->state->read($this->key(), []));
        $bucket = intdiv($this->clock->timestamp(), 3600);

        return array_filter($rows, fn ($row) => is_array($row) && ($row['bucket'] ?? null) === $bucket);
    }

    private function validate(mixed $rows): array
    {
        if (! is_array($rows) || count($rows) > 256) {
            throw new \RuntimeException('Invalid bounded HTTP metric state.');
        }
        foreach ($rows as $id => $row) {
            if (! is_string($id) || ! preg_match('/^[a-f0-9]{64}$/D', $id) || ! is_array($row) || array_diff(array_keys($row), ['bucket', 'count', 'latency_total_ms', 'outcomes']) !== [] || ! is_int($row['bucket'] ?? null) || ! is_int($row['count'] ?? null) || $row['count'] < 0 || $row['count'] > 1000000000 || ! is_int($row['latency_total_ms'] ?? null) || $row['latency_total_ms'] < 0 || $row['latency_total_ms'] > 1000000000000000 || ! is_array($row['outcomes'] ?? null) || count($row['outcomes']) > 6) {
                throw new \RuntimeException('Invalid HTTP metric row.');
            }
            foreach ($row['outcomes'] as $outcome => $count) {
                if (! in_array($outcome, self::OUTCOMES, true) || ! is_int($count) || $count < 0 || $count > 1000000000) {
                    throw new \RuntimeException('Invalid HTTP metric outcome.');
                }
            }
        }

        return $rows;
    }

    private function key(): string
    {
        return $this->state->key('http.metrics:'.$this->redactor->fingerprint((string) config('security.application')));
    }
}
