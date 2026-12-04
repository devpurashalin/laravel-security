<?php

namespace DevpuraShalin\Security\Tests\Integration;

use DevpuraShalin\Security\Contracts\RateLimiter;
use DevpuraShalin\Security\Services\State;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\Group;

#[Group('integration')]
#[Group('redis')]
final class RateLimiterCacheTest extends TestCase
{
    public function test_file_cache_alternative_serializes_concurrent_workers(): void
    {
        self::assertTrue(function_exists('pcntl_fork'), 'Concurrent verification requires pcntl.');
        $directory = sys_get_temp_dir().'/shield-rate-files-'.bin2hex(random_bytes(8));
        mkdir($directory, 0700, true);
        config(['cache.stores.rate_files' => ['driver' => 'file', 'path' => $directory, 'lock_path' => $directory.'/locks'], 'security.cache_store' => 'rate_files']);
        $results = [];
        $children = [];
        if (getenv('SHIELD_DB_DRIVER')) {
            DB::disconnect();
        }
        try {
            for ($worker = 0; $worker < 4; $worker++) {
                $file = $directory.'/worker-'.$worker.'.json';
                $results[] = $file;
                $pid = pcntl_fork();
                if ($pid === -1) {
                    throw new \RuntimeException('Cannot fork cache worker.');
                }
                if ($pid === 0) {
                    try {
                        $admitted = 0;
                        $limiter = app(RateLimiter::class);
                        for ($index = 0; $index < 10; $index++) {
                            app(State::class)->hit('shared-state-counter', 60);
                            if ($limiter->consume('shared-file-budget', [['algorithm' => 'sliding', 'seconds' => 60, 'limit' => 13]])->allowed) {
                                $admitted++;
                            }
                        }
                        file_put_contents($file, json_encode(['admitted' => $admitted], JSON_THROW_ON_ERROR));
                        exit(0);
                    } catch (\Throwable $error) {
                        fwrite(STDERR, 'Cache worker failed: '.$error::class."\n");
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
            $admitted = 0;
            foreach ($results as $file) {
                $admitted += json_decode(file_get_contents($file), true, 8, JSON_THROW_ON_ERROR)['admitted'];
            }
            self::assertSame(13, $admitted);
            self::assertSame(41, app(State::class)->hit('shared-state-counter', 60));
            self::assertFalse(app(RateLimiter::class)->consume('shared-file-budget', [['algorithm' => 'sliding', 'seconds' => 60, 'limit' => 13]])->allowed);
        } finally {
            if (getenv('SHIELD_DB_DRIVER')) {
                DB::purge();
            }
            $files = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($directory, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
            foreach ($files as $file) {
                $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
            }
            rmdir($directory);
        }
    }
}
