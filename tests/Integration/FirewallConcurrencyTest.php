<?php

namespace DevpuraShalin\Security\Tests\Integration;

use DevpuraShalin\Security\Contracts\FirewallStore;
use DevpuraShalin\Security\Firewall\Firewall;
use DevpuraShalin\Security\Services\State;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\Group;

#[Group('integration')]
#[Group('firewall-concurrency')]
final class FirewallConcurrencyTest extends TestCase
{
    public function test_authoritative_changes_survive_concurrent_workers_and_cache_eviction(): void
    {
        $socket = getenv('SHIELD_REDIS_SOCKET');
        $host = getenv('SHIELD_REDIS_HOST');
        if (! getenv('SHIELD_DB_DRIVER') || (! $socket && ! $host)) {
            self::markTestSkipped('Requires a disposable shared MySQL/PostgreSQL database and Redis.');
        }
        self::assertTrue(function_exists('pcntl_fork'), 'Concurrent certification requires pcntl.');
        config(['database.redis.client' => 'phpredis', 'database.redis.options.prefix' => 'shield-firewall-concurrent:'.bin2hex(random_bytes(8)).':', 'database.redis.default' => ['host' => $socket ?: $host, 'port' => $socket ? 0 : 6379, 'database' => 14], 'cache.stores.shield_redis' => ['driver' => 'redis', 'connection' => 'default'], 'security.cache_store' => 'shield_redis']);
        $firewall = app(Firewall::class);
        $firewall->block('ip', '192.0.2.1', 0);
        DB::disconnect();
        app('redis')->purge('default');
        $children = [];
        for ($worker = 0; $worker < 4; $worker++) {
            $pid = pcntl_fork();
            if ($pid === -1) {
                throw new \RuntimeException('Cannot fork firewall worker.');
            }
            if ($pid === 0) {
                try {
                    DB::purge();
                    app('redis')->purge('default');
                    $local = app(Firewall::class);
                    for ($index = 0; $index < 10; $index++) {
                        $local->block('user', 'worker-'.$worker.'-'.$index, 120, 'tenant-'.$worker);
                        if (! $local->restricted('ip', '192.0.2.1')) {
                            throw new \RuntimeException('Permanent restriction disappeared.');
                        }
                        $state = app(State::class);
                        $state->cache()->forget($state->key('firewall:v2:snapshot'));
                    }
                    DB::disconnect();
                    exit(0);
                } catch (\Throwable $error) {
                    fwrite(STDERR, 'Firewall worker failed: '.$error::class."\n");
                    exit(1);
                }
            }
            $children[] = $pid;
        }
        foreach ($children as $pid) {
            pcntl_waitpid($pid, $status);
            self::assertTrue(pcntl_wifexited($status));
            self::assertSame(0, pcntl_wexitstatus($status));
        }
        DB::purge();
        app('redis')->purge('default');
        foreach (range(0, 3) as $worker) {
            foreach (range(0, 9) as $index) {
                self::assertTrue($firewall->restricted('user', 'worker-'.$worker.'-'.$index, 'tenant-'.$worker));
                self::assertFalse($firewall->restricted('user', 'worker-'.$worker.'-'.$index, 'other'));
            }
        }
        self::assertSame(41, DB::table('security_firewall_rules')->count());
        self::assertSame(41, DB::table('security_audit_logs')->count());
        $snapshot = app(FirewallStore::class)->snapshot();
        self::assertSame((int) DB::table('security_firewall_revisions')->value('revision'), $snapshot['revision']);
        $firewall->unblock('ip', '192.0.2.1');
        $state = app(State::class);
        $state->cache()->forget($state->key('firewall:v2:snapshot'));
        self::assertFalse($firewall->restricted('ip', '192.0.2.1'));
    }
}
