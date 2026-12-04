<?php

namespace DevpuraShalin\Security\Tests\Integration;

use DevpuraShalin\Security\Firewall\Firewall;
use DevpuraShalin\Security\Services\State;
use DevpuraShalin\Security\Tests\TestCase;
use PHPUnit\Framework\Attributes\Group;

#[Group('integration')]
#[Group('redis')]
final class RedisTest extends TestCase
{
    public function test_shared_atomic_counters_restrictions_and_expiration(): void
    {
        $socket = getenv('SHIELD_REDIS_SOCKET');
        $host = getenv('SHIELD_REDIS_HOST');
        if (! $socket && ! $host) {
            self::markTestSkipped('Set SHIELD_REDIS_SOCKET or SHIELD_REDIS_HOST for Redis integration.');
        }
        config(['database.redis.client' => 'phpredis', 'database.redis.options.prefix' => 'shield-test:'.bin2hex(random_bytes(8)).':', 'database.redis.default' => ['host' => $socket ?: $host, 'port' => $socket ? 0 : 6379, 'database' => 14], 'cache.stores.shield_redis' => ['driver' => 'redis', 'connection' => 'default'], 'security.cache_store' => 'shield_redis']);
        $a = new State;
        $b = new State;
        for ($i = 1; $i <= 100; $i++) {
            self::assertSame($i, ($i % 2 ? $a : $b)->hit('shared', 60));
        }
        $fa = new Firewall($a);
        $fb = new Firewall($b);
        $fa->block('ip', '192.0.2.1', 30);
        self::assertTrue($fb->restricted('ip', '192.0.2.1'));
        $fb->unblock('ip', '192.0.2.1');
        self::assertFalse($fa->restricted('ip', '192.0.2.1'));
        $key = $a->key('counter:shared:'.intdiv(time(), 60));
        self::assertGreaterThan(0, app('redis')->connection()->ttl($a->cache()->getStore()->getPrefix().$key));

        if (function_exists('pcntl_fork')) {
            $children = [];
            for ($worker = 0; $worker < 4; $worker++) {
                $pid = pcntl_fork();
                if ($pid === -1) {
                    throw new \RuntimeException('Cannot fork integration worker.');
                }
                if ($pid === 0) {
                    app('redis')->purge('default');
                    for ($j = 0; $j < 250; $j++) {
                        (new State)->hit('concurrent', 3600);
                    }
                    exit(0);
                }
                $children[] = $pid;
            }
            foreach ($children as $pid) {
                pcntl_waitpid($pid, $status);
                self::assertSame(0, pcntl_wexitstatus($status));
            }
            self::assertSame(1001, $a->hit('concurrent', 3600));
        }
    }
}
