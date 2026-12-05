<?php

namespace DevpuraShalin\Security\Tests\Integration;

use DevpuraShalin\Security\Contracts\RuntimeModeStore;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Services\DatabaseRuntimeModeStore;
use DevpuraShalin\Security\Services\State;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\Group;

#[Group('integration')]
#[Group('runtime-concurrency')]
final class RuntimeModeConcurrencyTest extends TestCase
{
    public function test_named_autonomous_mode_connection_survives_host_transaction_rollback(): void
    {
        if (! getenv('SHIELD_DB_DRIVER')) {
            self::markTestSkipped('Requires a disposable shared MySQL/PostgreSQL database.');
        }
        $default = DB::getDefaultConnection();
        config(['database.connections.runtime_other' => config('database.connections.'.$default), 'security.runtime.connection' => 'runtime_other']);
        $host = DB::connection($default);
        $host->beginTransaction();
        try {
            self::assertSame(0, $host->table('security_runtime_modes')->count());
            app(State::class)->setMode('protect');
            self::assertSame('protect', app(State::class)->mode());
        } finally {
            $host->rollBack();
        }
        try {
            app(State::class)->cache()->flush();
            self::assertSame('protect', app(State::class)->mode());
            self::assertCount(1, app(RuntimeModeStore::class)->history());
            self::assertSame(1, DB::connection('runtime_other')->table('security_audit_logs')->where('action', 'runtime.mode')->count());
        } finally {
            DB::purge('runtime_other');
        }
    }

    public function test_competing_administrators_share_one_revision_despite_snapshot_eviction(): void
    {
        $socket = getenv('SHIELD_REDIS_SOCKET');
        $host = getenv('SHIELD_REDIS_HOST');
        if (! getenv('SHIELD_DB_DRIVER') || (! $socket && ! $host)) {
            self::markTestSkipped('Requires a disposable shared MySQL/PostgreSQL database and Redis.');
        }
        self::assertTrue(function_exists('pcntl_fork'));
        config(['database.redis.client' => 'phpredis', 'database.redis.options.prefix' => 'shield-runtime-concurrent:'.bin2hex(random_bytes(8)).':', 'database.redis.default' => ['host' => $socket ?: $host, 'port' => $socket ? 0 : 6379, 'database' => 14], 'cache.stores.runtime_redis' => ['driver' => 'redis', 'connection' => 'default'], 'security.cache_store' => 'runtime_redis']);
        $store = app(RuntimeModeStore::class);
        $initial = $store->change('protect', 'operator');
        $directory = sys_get_temp_dir().'/shield-runtime-'.bin2hex(random_bytes(8));
        mkdir($directory, 0700);
        DB::disconnect();
        app('redis')->purge('default');
        $children = [];
        try {
            for ($worker = 0; $worker < 4; $worker++) {
                $pid = pcntl_fork();
                if ($pid === -1) {
                    throw new \RuntimeException('Cannot fork runtime mode worker.');
                }
                if ($pid === 0) {
                    try {
                        DB::purge();
                        app('redis')->purge('default');
                        $local = app(RuntimeModeStore::class);
                        $won = 0;
                        try {
                            $local->change('strict', 'operator-'.$worker, $initial['revision']);
                            $won = 1;
                        } catch (ControlUnavailable $error) {
                            if (! $error->getPrevious() instanceof \LogicException) {
                                throw $error;
                            }
                        }
                        $key = app(DatabaseRuntimeModeStore::class)->cacheKey();
                        for ($index = 0; $index < 10; $index++) {
                            app(State::class)->cache()->forget($key);
                            if ($local->snapshot()['mode'] !== 'strict') {
                                throw new \RuntimeException('A superseded protection mode was republished.');
                            }
                        }
                        file_put_contents($directory.'/'.$worker, (string) $won);
                        DB::disconnect();
                        exit(0);
                    } catch (\Throwable $error) {
                        fwrite(STDERR, 'Runtime mode worker failed: '.$error::class."\n");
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
            self::assertSame(1, array_sum(array_map(fn ($worker) => (int) file_get_contents($directory.'/'.$worker), range(0, 3))));
            DB::purge();
            app('redis')->purge('default');
            $final = $store->snapshot();
            self::assertSame('strict', $final['mode']);
            self::assertSame($initial['revision'] + 1, $final['revision']);
            self::assertCount(2, $store->history());
            self::assertSame(2, DB::table('security_audit_logs')->where('action', 'runtime.mode')->count());
        } finally {
            DB::purge();
            app('redis')->purge('default');
            foreach (glob($directory.'/*') as $file) {
                unlink($file);
            }
            rmdir($directory);
        }
    }
}
