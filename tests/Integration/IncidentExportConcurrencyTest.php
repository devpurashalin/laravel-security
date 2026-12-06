<?php

namespace DevpuraShalin\Security\Tests\Integration;

use DevpuraShalin\Security\Contracts\IncidentExportStore;
use DevpuraShalin\Security\Jobs\BuildIncidentExport;
use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Queue;
use PHPUnit\Framework\Attributes\Group;

#[Group('integration')]
#[Group('incident-export-concurrency')]
final class IncidentExportConcurrencyTest extends TestCase
{
    private string $root;

    protected function setUp(): void
    {
        parent::setUp();
        if (! getenv('SHIELD_DB_DRIVER')) {
            self::markTestSkipped('Requires disposable shared PostgreSQL/MySQL fixtures.');
        }
        self::assertTrue(function_exists('pcntl_fork'));
        $this->root = realpath(sys_get_temp_dir()).'/shield-export-race-'.bin2hex(random_bytes(8));
        mkdir($this->root, 0700);
        config(['security.incidents.exports.enabled' => true, 'security.incidents.exports.path' => $this->root, 'security.incidents.exports.queue_connection' => 'database', 'queue.connections.database.retry_after' => 180]);
        Queue::fake([BuildIncidentExport::class]);
    }

    protected function tearDown(): void
    {
        DB::purge();
        if (isset($this->root) && is_dir($this->root)) {
            self::assertTrue(app('files')->deleteDirectory($this->root));
        }
        parent::tearDown();
    }

    private function actor(): string
    {
        return app(Redactor::class)->fingerprint('worker');
    }

    private function race(callable $operation): array
    {
        DB::disconnect();
        $children = [];
        for ($index = 0; $index < 4; $index++) {
            $pid = pcntl_fork();
            if ($pid === -1) {
                throw new \RuntimeException('Cannot fork private export worker.');
            }
            if ($pid === 0) {
                try {
                    DB::purge();
                    $code = $operation();
                    DB::disconnect();
                    exit($code);
                } catch (\Throwable $error) {
                    fwrite(STDERR, 'Private export worker failed: '.$error::class.($error instanceof QueryException ? ' SQLSTATE='.$error->getCode().' native='.(string) ($error->errorInfo[1] ?? '') : '')."\n");
                    exit(1);
                }
            }
            $children[] = $pid;
        }
        $codes = [];
        foreach ($children as $pid) {
            pcntl_waitpid($pid, $status);
            self::assertTrue(pcntl_wifexited($status));
            $codes[] = pcntl_wexitstatus($status);
        }
        DB::purge();
        sort($codes);

        return $codes;
    }

    public function test_competing_admission_preserves_exact_tenant_reservations(): void
    {
        $codes = $this->race(function (): int {
            try {
                app(IncidentExportStore::class)->request('tenant', $this->actor(), 'json', []);

                return 0;
            } catch (\RuntimeException $error) {
                if ($error->getMessage() !== 'Private incident export capacity exhausted.') {
                    throw $error;
                }

                return 2;
            }
        });
        self::assertSame([0, 0, 2, 2], $codes);
        self::assertSame(2, DB::table('security_incident_exports')->count());
        self::assertSame(2, (int) DB::table('security_incident_export_capacity')->value('jobs'));
        self::assertSame(2 * 33565216, (int) DB::table('security_incident_export_capacity')->value('bytes'));
    }

    public function test_competing_builds_publish_one_authenticated_object(): void
    {
        $record = app(IncidentExportStore::class)->request(null, $this->actor(), 'json', []);
        $codes = $this->race(function () use ($record): int {
            try {
                app(IncidentExportStore::class)->process($record['id']);

                return 0;
            } catch (\RuntimeException $error) {
                if ($error->getMessage() !== 'Private incident export is not available for building.') {
                    throw $error;
                }

                return 2;
            }
        });
        self::assertContains(0, $codes);
        self::assertNotContains(1, $codes);
        self::assertSame('ready', DB::table('security_incident_exports')->value('state'));
        self::assertSame(1, DB::table('security_audit_logs')->where('action', 'incident.export_ready')->count());
        self::assertCount(1, glob($this->root.'/*/*.qsf'));
        $file = app(IncidentExportStore::class)->open($record['id'], null, $this->actor());
        try {
            self::assertSame('[]', stream_get_contents($file->stream()));
        } finally {
            $file->close();
        }
    }

    public function test_killed_committed_owner_recovers_after_lease_expiry_without_extra_capacity(): void
    {
        $record = app(IncidentExportStore::class)->request(null, $this->actor(), 'json', []);
        DB::disconnect();
        $pid = pcntl_fork();
        self::assertNotSame(-1, $pid);
        if ($pid === 0) {
            try {
                DB::purge();
                DB::listen(function ($event): void {
                    if (str_contains($event->sql, 'security_incident_exports') && str_starts_with(strtolower($event->sql), 'update') && in_array('working', $event->bindings, true)) {
                        DB::connection()->afterCommit(function (): void {
                            file_put_contents($this->root.'/claimed', 'committed');
                            posix_kill(getmypid(), SIGSTOP);
                        });
                    }
                });
                app(IncidentExportStore::class)->process($record['id']);
                exit(1);
            } catch (\Throwable $error) {
                fwrite(STDERR, 'Private export death fixture failed: '.$error::class."\n");
                exit(1);
            }
        }
        try {
            $deadline = hrtime(true) / 1e9 + 5;
            while (! is_file($this->root.'/claimed') && hrtime(true) / 1e9 < $deadline) {
                usleep(10000);
            }
            self::assertFileExists($this->root.'/claimed');
            self::assertTrue(posix_kill($pid, SIGKILL));
            pcntl_waitpid($pid, $status);
            self::assertTrue(pcntl_wifsignaled($status));
            self::assertSame(SIGKILL, pcntl_wtermsig($status));
            $pid = 0;
            DB::purge();
            self::assertSame('working', DB::table('security_incident_exports')->value('state'));
            DB::table('security_incident_exports')->update(['lease_until' => '2000-01-01 00:00:00']);
            app(IncidentExportStore::class)->process($record['id']);
            self::assertSame('ready', DB::table('security_incident_exports')->value('state'));
            self::assertSame(1, (int) DB::table('security_incident_export_capacity')->value('jobs'));
            self::assertSame(1, DB::table('security_audit_logs')->where('action', 'incident.export_ready')->count());
        } finally {
            if ($pid > 0 && pcntl_waitpid($pid, $status, WNOHANG) === 0) {
                posix_kill($pid, SIGKILL);
                pcntl_waitpid($pid, $status);
            }
            DB::purge();
        }
    }
}
