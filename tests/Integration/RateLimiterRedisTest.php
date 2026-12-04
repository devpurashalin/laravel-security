<?php

namespace DevpuraShalin\Security\Tests\Integration;

use DevpuraShalin\Security\Contracts\RateLimiter;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\Group;

#[Group('integration')]
#[Group('redis')]
final class RateLimiterRedisTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        $socket = getenv('SHIELD_REDIS_SOCKET');
        $host = getenv('SHIELD_REDIS_HOST');
        if (! $socket && ! $host) {
            self::markTestSkipped('Requires disposable Redis.');
        }
        config(['database.redis.client' => 'phpredis', 'database.redis.options.prefix' => 'shield-rate-test:'.bin2hex(random_bytes(8)).':', 'database.redis.default' => ['host' => $socket ?: $host, 'port' => $socket ? 0 : 6379, 'database' => 14], 'cache.stores.shield_redis' => ['driver' => 'redis', 'connection' => 'default'], 'security.cache_store' => 'shield_redis']);
    }

    public function test_real_redis_fixed_sliding_and_simultaneous_budgets(): void
    {
        $limiter = app(RateLimiter::class);
        foreach (['fixed', 'sliding'] as $algorithm) {
            $windows = [['algorithm' => $algorithm, 'seconds' => 60, 'limit' => 2], ['algorithm' => 'fixed', 'seconds' => 3600, 'limit' => 3]];
            self::assertSame(1, $limiter->consume($algorithm, $windows)->remaining);
            self::assertTrue($limiter->consume($algorithm, $windows)->allowed);
            $denied = $limiter->consume($algorithm, $windows);
            self::assertFalse($denied->allowed);
            self::assertGreaterThanOrEqual(1, $denied->retryAfter);
            self::assertLessThanOrEqual(60, $denied->retryAfter);
        }
    }

    public function test_owner_checked_permits_expire_and_stale_workers_cannot_release_new_permits(): void
    {
        $limiter = app(RateLimiter::class);
        $first = $limiter->consume('concurrent', [], 1, 1);
        self::assertTrue($first->allowed);
        $limiter->release(array_replace($first->lease, ['owner' => str_repeat('0', 32)]));
        self::assertFalse($limiter->consume('concurrent', [], 1, 1)->allowed);
        usleep(1100000);
        self::assertFalse($limiter->renew($first->lease, 1));
        $next = $limiter->consume('concurrent', [], 1, 1);
        self::assertTrue($next->allowed);
        $limiter->release($first->lease);
        self::assertFalse($limiter->consume('concurrent', [], 1, 1)->allowed);
        self::assertTrue($limiter->renew($next->lease, 5));
        $limiter->release($next->lease);
        self::assertTrue($limiter->consume('concurrent', [], 1, 1)->allowed);
    }

    public function test_random_subjects_cannot_create_unbounded_keys(): void
    {
        config(['security.rate.subjects_per_shard' => 1]);
        $limiter = app(RateLimiter::class);
        $admitted = 0;
        $denied = 0;
        for ($index = 0; $index < 200; $index++) {
            $result = $limiter->consume('subject-'.$index, [['algorithm' => 'sliding', 'seconds' => 60, 'limit' => 1]]);
            if ($result->allowed) {
                $admitted++;
            } else {
                self::assertSame('capacity', $result->reason);
                $denied++;
            }
        }
        self::assertLessThanOrEqual(64, $admitted);
        self::assertGreaterThan(0, $denied);
        self::assertLessThanOrEqual(192, count(app('redis')->connection()->keys('*')));
    }

    public function test_concurrent_workers_cannot_overrun_a_sliding_budget(): void
    {
        self::assertTrue(function_exists('pcntl_fork'), 'Concurrent certification requires pcntl.');
        if (getenv('SHIELD_DB_DRIVER')) {
            DB::disconnect();
        }
        app('redis')->purge('default');
        $children = [];
        for ($worker = 0; $worker < 4; $worker++) {
            $pid = pcntl_fork();
            if ($pid === -1) {
                throw new \RuntimeException('Cannot fork limiter worker.');
            }
            if ($pid === 0) {
                try {
                    app('redis')->purge('default');
                    $limiter = app(RateLimiter::class);
                    for ($index = 0; $index < 25; $index++) {
                        if ($limiter->consume('shared-budget', [['algorithm' => 'sliding', 'seconds' => 60, 'limit' => 37]])->allowed) {
                            app('redis')->connection()->incr('admitted');
                        }
                    }
                    exit(0);
                } catch (\Throwable $error) {
                    fwrite(STDERR, 'Rate worker failed: '.$error::class."\n");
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
        app('redis')->purge('default');
        if (getenv('SHIELD_DB_DRIVER')) {
            DB::purge();
        }
        self::assertSame(37, (int) app('redis')->connection()->get('admitted'));
        self::assertFalse(app(RateLimiter::class)->consume('shared-budget', [['algorithm' => 'sliding', 'seconds' => 60, 'limit' => 37]])->allowed);
    }

    public function test_killed_worker_permit_recovers_by_expiration(): void
    {
        self::assertTrue(function_exists('pcntl_fork') && function_exists('posix_kill'), 'Worker crash verification requires pcntl and posix.');
        $file = sys_get_temp_dir().'/shield-rate-crash-'.bin2hex(random_bytes(8)).'.json';
        if (getenv('SHIELD_DB_DRIVER')) {
            DB::disconnect();
        }
        app('redis')->purge('default');
        $pid = pcntl_fork();
        if ($pid === -1) {
            throw new \RuntimeException('Cannot fork crash fixture.');
        }
        if ($pid === 0) {
            app('redis')->purge('default');
            $permit = app(RateLimiter::class)->consume('crashed-worker', [], 1, 2);
            file_put_contents($file, json_encode(['allowed' => $permit->allowed], JSON_THROW_ON_ERROR));
            while (true) {
                usleep(100000);
            }
        }
        try {
            for ($attempt = 0; $attempt < 200 && ! is_file($file); $attempt++) {
                usleep(10000);
            }
            self::assertFileExists($file);
            self::assertTrue(json_decode(file_get_contents($file), true, 8, JSON_THROW_ON_ERROR)['allowed']);
            self::assertFalse(app(RateLimiter::class)->consume('crashed-worker', [], 1, 2)->allowed);
        } finally {
            posix_kill($pid, SIGKILL);
            pcntl_waitpid($pid, $status);
            app('redis')->purge('default');
            if (getenv('SHIELD_DB_DRIVER')) {
                DB::purge();
            }
            if (is_file($file)) {
                unlink($file);
            }
        }
        self::assertTrue(pcntl_wifsignaled($status));
        self::assertSame(SIGKILL, pcntl_wtermsig($status));
        usleep(2100000);
        self::assertTrue(app(RateLimiter::class)->consume('crashed-worker', [], 1, 2)->allowed);
    }

    public function test_window_and_concurrency_denials_are_atomic_and_release_does_not_refund_quota(): void
    {
        $limiter = app(RateLimiter::class);
        $windows = [['algorithm' => 'sliding', 'seconds' => 60, 'limit' => 2]];
        $first = $limiter->consume('combined-window-permit', $windows, 1);
        self::assertTrue($first->allowed);
        self::assertFalse($limiter->consume('combined-window-permit', $windows, 1)->allowed);
        $limiter->release($first->lease);
        $second = $limiter->consume('combined-window-permit', $windows, 1);
        self::assertTrue($second->allowed);
        $limiter->release($second->lease);
        $exhausted = $limiter->consume('combined-window-permit', $windows, 1);
        self::assertFalse($exhausted->allowed);
        self::assertGreaterThanOrEqual(1, $exhausted->retryAfter);
        self::assertLessThanOrEqual(60, $exhausted->retryAfter);
    }
}
