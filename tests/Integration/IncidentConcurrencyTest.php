<?php

namespace DevpuraShalin\Security\Tests\Integration;

use DevpuraShalin\Security\Contracts\IncidentStore;
use DevpuraShalin\Security\Services\IncidentRetention;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\Group;

#[Group('integration')]
#[Group('incident-concurrency')]
final class IncidentConcurrencyTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        if (! getenv('SHIELD_DB_DRIVER')) {
            self::markTestSkipped('Requires disposable PostgreSQL/MySQL.');
        }
        self::assertTrue(function_exists('pcntl_fork'));
        config(['security.incidents.driver' => 'database']);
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

    private function record(string $id): void
    {
        app(IncidentStore::class)->record(['id' => $id, 'tenant' => 'tenant', 'identity' => 'subject', 'path_hash' => 'pseudonym', 'score' => 90, 'action' => 'monitor', 'rules' => [['rule' => 'fixture.concurrent', 'category' => 'resource', 'score' => 90]], 'occurred_at' => '2026-01-01T00:00:00Z']);
    }

    public function test_competing_queue_retries_keep_exact_aggregate_and_occurrence_counts(): void
    {
        $codes = $this->race(function (): int {
            for ($i = 0; $i < 20; $i++) {
                $this->record('shared-event-'.$i);
            }

            return 0;
        });
        self::assertSame([0, 0, 0, 0], $codes);
        self::assertSame(1, DB::table('security_incidents')->count());
        self::assertSame(20, (int) DB::table('security_incidents')->value('occurrences'));
        self::assertSame(20, DB::table('security_incident_occurrences')->count());
        self::assertSame(1, DB::table('security_incident_findings')->count());
    }

    public function test_competing_retention_workers_cannot_duplicate_deletion_or_steal_live_lease(): void
    {
        $this->record('retention-target');
        DB::table('security_incidents')->update(['recorded_at' => '2000-01-01 00:00:00']);
        $codes = $this->race(function (): int {
            try {
                app(IncidentRetention::class)->run(25, 'tenant');

                return 0;
            } catch (\RuntimeException $error) {
                if ($error->getMessage() !== 'Incident retention is already running.') {
                    throw $error;
                }

                return 2;
            }
        });
        self::assertContains(0, $codes);
        self::assertSame(0, DB::table('security_incidents')->count());
        self::assertSame(0, DB::table('security_incident_occurrences')->count());
        self::assertSame(0, DB::table('security_incident_findings')->count());
        self::assertSame(1, DB::table('security_audit_logs')->where('action', 'incident.retention_deleted')->count());
        self::assertNull(DB::table('security_incident_maintenance')->value('owner'));
    }
}
