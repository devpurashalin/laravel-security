<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use Illuminate\Cache\RedisStore;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Redis\Connections\PhpRedisConnection;

final class State
{
    public function cache(): Repository
    {
        return app('cache')->store(config('security.cache_store'));
    }

    public function key(string $value): string
    {
        return config('security.prefix').hash('sha256', $value);
    }

    public function mode(): string
    {
        return $this->cache()->get($this->key('mode'), config('security.mode'));
    }

    public function setMode(string $mode): void
    {
        if (! in_array($mode, ['disabled', 'monitor', 'protect', 'strict'])) {
            throw new \InvalidArgumentException('Invalid security mode');
        } $this->cache()->forever($this->key('mode'), $mode);
    }

    public function hit(string $identity, int $window): int
    {
        $key = $this->key('counter:'.$identity.':'.intdiv(time(), max(1, $window)));
        $store = $this->cache()->getStore();
        if ($store instanceof RedisStore) {
            $script = "local n=redis.call('INCR',KEYS[1]); if n == 1 then redis.call('EXPIRE',KEYS[1],ARGV[1]); end; return n";

            $connection = $store->connection();
            $arguments = $connection instanceof PhpRedisConnection
                ? [$script, [$store->getPrefix().$key, max(1, $window) + 1], 1]
                : [$script, 1, $store->getPrefix().$key, max(1, $window) + 1];

            return (int) $connection->command('eval', $arguments);
        }
        $this->cache()->add($key, 0, max(1, $window) + 1);

        return (int) $this->cache()->increment($key);
    }
}
