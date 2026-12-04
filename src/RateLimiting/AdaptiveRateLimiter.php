<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\RateLimiting;

use DevpuraShalin\Security\Contracts\RateClock;
use DevpuraShalin\Security\Contracts\RateLimiter;
use DevpuraShalin\Security\Data\RateLimitResult;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Services\State;
use Illuminate\Cache\RedisStore;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Redis\Connections\PhpRedisConnection;

final class AdaptiveRateLimiter implements RateLimiter
{
    private static array $scripts = [];

    public function __construct(private State $state, private Redactor $redactor, private RateClock $clock) {}

    public function consume(string $subject, array $windows, int $concurrency = 0, int $leaseSeconds = 120): RateLimitResult
    {
        $this->validate($subject, $windows, $concurrency, $leaseSeconds);
        [$id, $shard, $keys] = $this->keys($subject);
        $owner = bin2hex(random_bytes(16));
        $ttl = max(array_merge([$concurrency > 0 ? $leaseSeconds : 0], array_column($windows, 'seconds'))) * 1000 + 1000;
        $capacity = (int) config('security.rate.subjects_per_shard', 256);
        $maximum = (int) config('security.rate.max_events', 1024);
        try {
            $store = $this->state->cache()->getStore();
            if ($store instanceof RedisStore) {
                $result = $this->eval($store, 'rate-consume', $keys, [$id, json_encode(array_values($windows), JSON_THROW_ON_ERROR), $capacity, $maximum, $concurrency, $leaseSeconds * 1000, $owner, $ttl]);
                $allowed = $result[0] === 1;

                return new RateLimitResult($allowed, $result[1], $result[2], $allowed && $concurrency > 0 ? ['id' => $id, 'shard' => $shard, 'owner' => $owner] : null, $result[3]);
            }

            return $this->locked($keys[0], function () use ($id, $shard, $keys, $windows, $concurrency, $leaseSeconds, $owner, $ttl, $capacity, $maximum) {
                $now = $this->clock->milliseconds();
                $subjects = $this->state->read($keys[0], []);
                $subjects = array_filter($subjects, fn ($value) => $value['expires'] > $now);
                if (! isset($subjects[$id]) && count($subjects) >= $capacity) {
                    return new RateLimitResult(false, max(1, (int) ceil((min(array_column($subjects, 'expires')) - $now) / 1000)), 0, null, 'capacity');
                }
                $result = (new WindowCalculator)->consume($subjects[$id]['state'] ?? [], $now, $windows, $concurrency, $leaseSeconds * 1000, $owner, $maximum);
                $subjects[$id] = ['expires' => max($now, $result['state']['last']) + $ttl, 'state' => $result['state']];
                if (! $this->state->cache()->put($keys[0], $subjects, 86401)) {
                    throw new \RuntimeException('Cannot persist rate limit state.');
                }

                return new RateLimitResult($result['allowed'], $result['retry_after'], $result['remaining'], $result['allowed'] && $concurrency > 0 ? ['id' => $id, 'shard' => $shard, 'owner' => $owner] : null);
            });
        } catch (\Throwable $error) {
            throw new ControlUnavailable('rate_limit', $error);
        }
    }

    public function release(array $lease): void
    {
        $this->permit($lease, 'release', 0);
    }

    public function renew(array $lease, int $seconds): bool
    {
        if ($seconds < 1 || $seconds > 3600) {
            throw new \InvalidArgumentException('Invalid permit lifetime.');
        }

        return $this->permit($lease, 'renew', $seconds);
    }

    private function permit(array $lease, string $operation, int $seconds): bool
    {
        if (! isset($lease['id'], $lease['shard'], $lease['owner']) || ! is_string($lease['id']) || ! preg_match('/^[a-f0-9]{64}$/D', $lease['id']) || ! is_int($lease['shard']) || $lease['shard'] < 0 || $lease['shard'] >= 64 || ! is_string($lease['owner']) || ! preg_match('/^[a-f0-9]{32}$/D', $lease['owner'])) {
            throw new \InvalidArgumentException('Invalid concurrency lease.');
        }
        $keys = $this->storageKeys($lease['id'], $lease['shard']);
        try {
            $store = $this->state->cache()->getStore();
            if ($store instanceof RedisStore) {
                return $this->eval($store, 'rate-permit', [$keys[3], $keys[0]], [$lease['owner'], $operation, $seconds * 1000, $lease['id']]) === 1;
            }

            return $this->locked($keys[0], function () use ($keys, $lease, $operation, $seconds) {
                $now = $this->clock->milliseconds();
                $subjects = $this->state->read($keys[0], []);
                $now = max($now, $subjects[$lease['id']]['state']['last'] ?? $now);
                $expires = $subjects[$lease['id']]['state']['permits'][$lease['owner']] ?? 0;
                if ($expires <= $now) {
                    if ($expires > 0) {
                        unset($subjects[$lease['id']]['state']['permits'][$lease['owner']]);
                        $subjects[$lease['id']]['state']['last'] = $now;
                        if (! $this->state->cache()->put($keys[0], $subjects, 86401)) {
                            throw new \RuntimeException('Cannot retire expired concurrency permit.');
                        }
                    }

                    return false;
                }
                $subjects[$lease['id']]['state']['last'] = $now;
                if ($operation === 'release') {
                    unset($subjects[$lease['id']]['state']['permits'][$lease['owner']]);
                } else {
                    $subjects[$lease['id']]['state']['permits'][$lease['owner']] = max($expires, $now + $seconds * 1000);
                    $subjects[$lease['id']]['expires'] = max($subjects[$lease['id']]['expires'], $now + $seconds * 1000);
                }
                if (! $this->state->cache()->put($keys[0], $subjects, 86401)) {
                    throw new \RuntimeException('Cannot persist concurrency state.');
                }

                return true;
            });
        } catch (\Throwable $error) {
            throw new ControlUnavailable('rate_limit', $error);
        }
    }

    private function keys(string $subject): array
    {
        $id = $this->redactor->fingerprint(json_encode([config('security.application'), $subject], JSON_THROW_ON_ERROR));
        $shard = hexdec(substr($id, 0, 8)) % 64;

        return [$id, $shard, $this->storageKeys($id, $shard)];
    }

    private function storageKeys(string $id, int $shard): array
    {
        $namespace = $this->state->key('rate:v2:'.config('security.application'));
        $base = $namespace.':{'.hash('sha256', $namespace.':'.$shard).'}';

        return [$base.':subjects', $base.':'.$id.':fixed', $base.':'.$id.':events', $base.':'.$id.':permits'];
    }

    private function locked(string $key, callable $callback): mixed
    {
        $store = $this->state->cache()->getStore();
        if (! $store instanceof LockProvider) {
            throw new \RuntimeException('A lock-capable cache is required.');
        }

        return $store->lock($key.':lock', 10)->block(3, $callback);
    }

    private function eval(RedisStore $store, string $name, array $keys, array $arguments): mixed
    {
        if (! isset(self::$scripts[$name])) {
            $script = file_get_contents(__DIR__.'/../../resources/lua/'.$name.'.lua');
            if ($script === false) {
                throw new \RuntimeException('Rate limiter script unavailable.');
            }
            self::$scripts[$name] = $script;
        }
        $connection = $store->connection();
        $keys = array_map(fn ($key) => $store->getPrefix().$key, $keys);

        return $connection->command('eval', $connection instanceof PhpRedisConnection
            ? [self::$scripts[$name], array_merge($keys, $arguments), count($keys)]
            : array_merge([self::$scripts[$name], count($keys)], $keys, $arguments));
    }

    private function validate(string $subject, array $windows, int $concurrency, int $leaseSeconds): void
    {
        if ($subject === '' || preg_match('//u', $subject) !== 1 || strlen($subject) > 2048 || count($windows) > 4 || ($windows === [] && $concurrency === 0) || $concurrency < 0 || $concurrency > 1024 || $leaseSeconds < 1 || $leaseSeconds > 3600) {
            throw new \InvalidArgumentException('Invalid rate budget.');
        }
        $capacity = config('security.rate.subjects_per_shard', 256);
        $maximum = config('security.rate.max_events', 1024);
        if (! is_int($capacity) || $capacity < 1 || $capacity > 1024 || ! is_int($maximum) || $maximum < 1 || $maximum > 4096) {
            throw new \InvalidArgumentException('Invalid rate capacity.');
        }
        foreach ($windows as $window) {
            if (! is_array($window) || ! isset($window['algorithm'], $window['seconds'], $window['limit']) || ! in_array($window['algorithm'], ['fixed', 'sliding'], true) || ! is_int($window['seconds']) || $window['seconds'] < 1 || $window['seconds'] > 86400 || ! is_int($window['limit']) || $window['limit'] < 1 || $window['limit'] > 1000000000 || ($window['algorithm'] === 'sliding' && $window['limit'] > $maximum)) {
                throw new \InvalidArgumentException('Invalid rate window.');
            }
        }
    }
}
