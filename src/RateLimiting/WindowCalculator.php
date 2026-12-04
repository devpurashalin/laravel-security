<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\RateLimiting;

/** Pure bounded window/permit calculation used by lock-backed cache stores. */
final class WindowCalculator
{
    public function consume(array $state, int $now, array $windows, int $concurrency, int $leaseMilliseconds, string $owner, int $maxEvents): array
    {
        $now = max($now, $state['last'] ?? $now);
        $fixed = [];
        $events = $state['events'] ?? [];
        sort($events, SORT_NUMERIC);
        $permits = array_filter($state['permits'] ?? [], fn ($expires) => $expires > $now);
        $longest = 0;
        $retry = 0;
        $remaining = PHP_INT_MAX;
        foreach ($windows as $window) {
            $milliseconds = $window['seconds'] * 1000;
            if ($window['algorithm'] === 'fixed') {
                $start = intdiv($now, $milliseconds) * $milliseconds;
                $previous = $state['fixed'][$window['seconds']] ?? [];
                $count = ($previous['start'] ?? null) === $start ? $previous['count'] : 0;
                $fixed[$window['seconds']] = ['start' => $start, 'count' => $count];
                if ($count >= $window['limit']) {
                    $retry = max($retry, $start + $milliseconds - $now);
                }
            } else {
                $longest = max($longest, $milliseconds);
                $active = array_values(array_filter($events, fn ($timestamp) => $timestamp > $now - $milliseconds));
                $count = count($active);
                if ($count >= $window['limit']) {
                    $retry = max($retry, $active[$count - $window['limit']] + $milliseconds - $now);
                }
            }
            $remaining = min($remaining, max(0, $window['limit'] - $count - 1));
        }
        $events = array_values(array_filter($events, fn ($timestamp) => $timestamp > $now - $longest));
        if ($longest > 0 && count($events) >= $maxEvents) {
            $retry = max($retry, $events[0] + $longest - $now);
        }
        if ($concurrency > 0) {
            $remaining = min($remaining, max(0, $concurrency - count($permits) - 1));
            if (count($permits) >= $concurrency) {
                $retry = max($retry, min($permits) - $now);
            }
        }
        $allowed = $retry === 0;
        if ($allowed) {
            foreach ($fixed as &$counter) {
                $counter['count']++;
            }
            unset($counter);
            if ($longest > 0) {
                $events[] = $now;
            }
            if ($concurrency > 0) {
                $permits[$owner] = $now + $leaseMilliseconds;
            }
        }

        return ['state' => ['last' => $now, 'fixed' => $fixed, 'events' => $events, 'permits' => $permits], 'allowed' => $allowed, 'retry_after' => (int) ceil($retry / 1000), 'remaining' => $allowed ? ($remaining === PHP_INT_MAX ? 0 : $remaining) : 0];
    }
}
