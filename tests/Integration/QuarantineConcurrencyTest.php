<?php

namespace DevpuraShalin\Security\Tests\Integration;

use DevpuraShalin\Security\Contracts\FileScanner;
use DevpuraShalin\Security\Contracts\QuarantineStore;
use DevpuraShalin\Security\Data\FileScanResult;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\Group;

#[Group('integration')]
#[Group('quarantine-concurrency')]
final class QuarantineConcurrencyTest extends TestCase
{
    private string $root;

    protected function setUp(): void
    {
        parent::setUp();
        $socket = getenv('SHIELD_REDIS_SOCKET');
        $host = getenv('SHIELD_REDIS_HOST');
        if (! getenv('SHIELD_DB_DRIVER') || (! $socket && ! $host)) {
            self::markTestSkipped('Requires disposable shared PostgreSQL/MySQL and Redis fixtures.');
        }
        self::assertTrue(function_exists('pcntl_fork'));
        $this->root = realpath(sys_get_temp_dir()).'/shield-quarantine-race-'.bin2hex(random_bytes(8));
        config(['security.quarantine.enabled' => true, 'security.quarantine.path' => $this->root,
            'security.uploads.allowed' => ['txt' => ['text/plain']],
            'database.redis.client' => 'phpredis',
            'database.redis.options.prefix' => 'quarantine-race:'.bin2hex(random_bytes(8)).':',
            'database.redis.default' => ['host' => $socket ?: $host, 'port' => $socket ? 0 : 6379, 'database' => 14],
            'cache.stores.quarantine_redis' => ['driver' => 'redis', 'connection' => 'default'],
            'security.cache_store' => 'quarantine_redis']);
    }

    protected function tearDown(): void
    {
        try {
            DB::purge('quarantine_other');
            if (isset($this->root) && is_dir($this->root)) {
                self::assertTrue(app('files')->deleteDirectory($this->root));
            }
        } finally {
            parent::tearDown();
        }
    }

    private function race(callable $operation): void
    {
        DB::disconnect();
        app('redis')->purge('default');
        $children = [];
        try {
            for ($index = 0; $index < 4; $index++) {
                $pid = pcntl_fork();
                if ($pid === -1) {
                    throw new \RuntimeException('Cannot fork quarantine fixture worker.');
                }
                if ($pid === 0) {
                    try {
                        DB::purge();
                        app('redis')->purge('default');
                        $operation();
                        DB::disconnect();
                        exit(0);
                    } catch (\Throwable $error) {
                        fwrite(STDERR, 'Quarantine worker failed: '.$error::class."\n");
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
        } finally {
            DB::purge();
            app('redis')->purge('default');
        }
    }

    public function test_competing_admission_cannot_exceed_global_or_tenant_capacity(): void
    {
        config(['security.quarantine.max_records' => 1, 'security.quarantine.max_tenant_records' => 1]);
        // Initialize the owned root before the race; capacity rows remain absent.
        app(QuarantineStore::class);
        $this->race(function (): void {
            try {
                app(QuarantineStore::class)->stage(UploadedFile::fake()->createWithContent('fixture.txt', 'owned bounded bytes'), 'tenant', 'worker');
                app('redis')->connection()->incr('admitted');
            } catch (ControlUnavailable) {
                app('redis')->connection()->incr('refused');
            }
        });
        self::assertSame('1', (string) app('redis')->connection()->get('admitted'));
        self::assertSame('3', (string) app('redis')->connection()->get('refused'));
        self::assertSame(1, DB::table('security_quarantine')->where('ready', true)->count());
        self::assertSame(2, DB::table('security_quarantine_capacity')->count());
        foreach (DB::table('security_quarantine_capacity')->get() as $capacity) {
            self::assertSame(1, (int) $capacity->records);
            self::assertSame((int) DB::table('security_quarantine')->value('stored_bytes'), (int) $capacity->bytes);
        }
        self::assertCount(1, glob($this->root.'/*/*.qsf'));
    }

    public function test_competing_inspection_scans_one_immutable_object_once(): void
    {
        $this->app->bind(FileScanner::class, fn () => new class implements FileScanner
        {
            public function scan(mixed $stream, int $maximumBytes, float $timeout): FileScanResult
            {
                app('redis')->connection()->incr('scans');
                usleep(250000);

                return new FileScanResult('clean', 'fixture.clean');
            }
        });
        $record = app(QuarantineStore::class)->stage(UploadedFile::fake()->createWithContent('fixture.txt', 'owned scan fixture'), 'tenant', 'worker');
        $this->race(function () use ($record): void {
            app(QuarantineStore::class)->inspect($record['id'], 'tenant', 'scan-worker');
        });
        self::assertSame('1', (string) app('redis')->connection()->get('scans'));
        $result = app(QuarantineStore::class)->find($record['id'], 'tenant');
        self::assertSame('approved', $result['status']);
        self::assertTrue($result['releasable']);
        self::assertFalse($result['processing']);
        self::assertSame(1, DB::table('security_audit_logs')->where('action', 'quarantine.inspected')->count());
        self::assertSame([], glob($this->root.'/*/*.working'));
    }

    public function test_autonomous_capture_survives_host_transaction_rollback(): void
    {
        $default = DB::getDefaultConnection();
        config(['database.connections.quarantine_other' => config('database.connections.'.$default),
            'security.quarantine.connection' => 'quarantine_other']);
        $host = DB::connection();
        $host->beginTransaction();
        try {
            $record = app(QuarantineStore::class)->stage(UploadedFile::fake()->createWithContent('fixture.txt', 'owned autonomous bytes'), null, 'worker');
        } finally {
            $host->rollBack();
        }
        $store = app(QuarantineStore::class);
        self::assertSame('pending', $store->find($record['id'], null)['status']);
        self::assertSame('approved', $store->inspect($record['id'], null, 'worker')['status']);
        $reader = $store->openApproved($record['id'], null, 'operator');
        try {
            self::assertSame('owned autonomous bytes', stream_get_contents($reader->stream()));
        } finally {
            $reader->close();
        }
        self::assertSame(1, DB::connection('quarantine_other')->table('security_audit_logs')->where('action', 'quarantine.released')->count());
    }
}
