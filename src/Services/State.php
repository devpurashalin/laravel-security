<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\RateLimiter;
use DevpuraShalin\Security\Contracts\RuntimeModeStore;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use Illuminate\Cache\RedisStore;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Redis\Connections\PhpRedisConnection;

final class State
{
    public function cache(): Repository
    {
        try {
            return app('cache')->store(config('security.cache_store'));
        } catch (\Throwable $e) {
            throw new ControlUnavailable('cache', $e);
        }
    }

    public function read(string $key, mixed $default = null): mixed
    {
        try {
            return $this->cache()->get($key, $default);
        } catch (\Throwable $e) {
            throw new ControlUnavailable('cache', $e);
        }
    }

    public function key(string $value): string
    {
        return config('security.prefix').hash('sha256', $value);
    }

    public function mode(): string
    {
        try {
            $mode = app(RuntimeModeStore::class)->snapshot()['mode'] ?? config('security.mode');
            if (! in_array($mode, ['disabled', 'monitor', 'protect', 'strict'], true)) {
                throw new \UnexpectedValueException('Invalid mode state.');
            }

            return $mode;
        } catch (\Throwable $e) {
            throw new ControlUnavailable('mode', $e);
        }
    }

    public function setMode(string $mode): void
    {
        if (! in_array($mode, ['disabled', 'monitor', 'protect', 'strict'])) {
            throw new \InvalidArgumentException('Invalid security mode');
        }
        app(RuntimeModeStore::class)->change($mode, 'console-operator');
    }

    public function hit(string $identity, int $window): int
    {
        try {
            $window = max(1, $window);
            // Finite internal metric names do not need identity admission. All dynamic
            // behaviour counters share the limiter's bounded subject registry.
            if (! in_array($identity, ['metric:inspected', 'metric:threats', 'metric:block', 'metric:limit'], true)) {
                $admission = app(RateLimiter::class)->consume('counter:'.$window.':'.$identity, [['algorithm' => 'fixed', 'seconds' => $window, 'limit' => 1000000000]]);
                if (! $admission->allowed) {
                    throw new ControlUnavailable('counter_capacity');
                }
            }
            $key = $this->key('counter:'.$identity.':'.intdiv(time(), max(1, $window)));
            $store = $this->cache()->getStore();
            if ($store instanceof RedisStore) {
                $script = "local n=redis.call('INCR',KEYS[1]); if n == 1 then redis.call('EXPIRE',KEYS[1],ARGV[1]); end; return n";

                $connection = $store->connection();
                $arguments = $connection instanceof PhpRedisConnection
                    ? [$script, [$store->getPrefix().$key, max(1, $window) + 1], 1]
                    : [$script, 1, $store->getPrefix().$key, max(1, $window) + 1];

                $value = $connection->command('eval', $arguments);
                if (! is_int($value) || $value < 1) {
                    throw new \UnexpectedValueException('Atomic counter returned an invalid result.');
                }

                return $value;
            }
            if (! $store instanceof LockProvider) {
                throw new \RuntimeException('Atomic counters require a lock-capable cache.');
            }

            return $store->lock($key.':lock', 10)->block(3, function () use ($key, $window) {
                $value = $this->cache()->get($key, 0);
                if (! is_int($value) || $value < 0 || $value === PHP_INT_MAX) {
                    throw new \UnexpectedValueException('Invalid counter state.');
                }
                $value++;
                if (! $this->cache()->put($key, $value, $window + 1)) {
                    throw new \RuntimeException('Cannot persist atomic counter.');
                }

                return $value;
            });
        } catch (\Throwable $e) {
            throw new ControlUnavailable('cache', $e);
        }
    }
}
