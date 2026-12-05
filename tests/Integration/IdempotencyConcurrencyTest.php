<?php

namespace DevpuraShalin\Security\Tests\Integration;

use DevpuraShalin\Security\Contracts\IdempotencyStore;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\Group;

#[Group('integration')]
#[Group('idempotency-concurrency')]
final class IdempotencyConcurrencyTest extends TestCase
{
    public function test_autonomous_ledger_preserves_claims_despite_an_older_host_transaction(): void
    {
        if (! getenv('SHIELD_DB_DRIVER')) {
            self::markTestSkipped('Requires a disposable shared MySQL/PostgreSQL database.');
        }
        $default = DB::getDefaultConnection();
        config(['database.connections.idem_other' => config('database.connections.'.$default)]);
        $first = DB::connection($default);
        $first->beginTransaction();
        try {
            self::assertSame(0, $first->table('security_idempotency')->count());
            config(['security.api.idempotency.connection' => 'idem_other']);
            $owned = app(IdempotencyStore::class)->claim(str_repeat('a', 64), str_repeat('b', 64), 60);
            self::assertSame('owned', $owned->state);
            DB::setDefaultConnection($default);
            $duplicate = app(IdempotencyStore::class)->claim(str_repeat('a', 64), str_repeat('b', 64), 60);
            self::assertSame('pending', $duplicate->state);
            self::assertNull($duplicate->owner);
            self::assertSame(1, $first->table('security_idempotency_capacity')->where('id', 1)->lockForUpdate()->value('records'));
        } finally {
            DB::setDefaultConnection($default);
            $first->rollBack();
            DB::purge('idem_other');
        }
    }

    public function test_workers_share_one_owner_and_cannot_overrun_durable_capacity(): void
    {
        if (! getenv('SHIELD_DB_DRIVER')) {
            self::markTestSkipped('Requires a disposable shared MySQL/PostgreSQL database.');
        }
        self::assertTrue(function_exists('pcntl_fork'));
        config(['security.api.idempotency.max_records' => 8]);
        $directory = sys_get_temp_dir().'/shield-idempotency-'.bin2hex(random_bytes(8));
        mkdir($directory, 0700);
        DB::disconnect();
        $children = [];
        try {
            for ($worker = 0; $worker < 4; $worker++) {
                $pid = pcntl_fork();
                if ($pid === -1) {
                    throw new \RuntimeException('Cannot fork claim worker.');
                }
                if ($pid === 0) {
                    try {
                        DB::purge();
                        $store = app(IdempotencyStore::class);
                        $owned = 0;
                        for ($index = 0; $index < 20; $index++) {
                            $claim = $store->claim(str_repeat('a', 64), str_repeat('b', 64), 60);
                            $owned += $claim->state === 'owned' ? 1 : 0;
                        }
                        for ($index = 0; $index < 10; $index++) {
                            try {
                                $store->claim(hash('sha256', $worker.':'.$index), str_repeat('c', 64), 60);
                            } catch (ControlUnavailable $error) {
                                if (! str_contains($error->getPrevious()?->getMessage() ?? '', 'capacity unavailable')) {
                                    throw $error;
                                }
                            }
                        }
                        file_put_contents($directory.'/'.$worker, (string) $owned);
                        DB::disconnect();
                        exit(0);
                    } catch (\Throwable $error) {
                        fwrite(STDERR, 'Idempotency worker failed: '.$error::class."\n");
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
            $owned = 0;
            foreach (range(0, 3) as $worker) {
                $owned += (int) file_get_contents($directory.'/'.$worker);
            }
            DB::purge();
            self::assertSame(1, $owned);
            self::assertSame(8, DB::table('security_idempotency')->count());
            self::assertSame(8, DB::table('security_idempotency_capacity')->value('records'));
        } finally {
            DB::purge();
            foreach (glob($directory.'/*') as $file) {
                unlink($file);
            }
            rmdir($directory);
        }
    }
}
