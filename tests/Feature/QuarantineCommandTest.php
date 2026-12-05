<?php

namespace DevpuraShalin\Security\Tests\Feature;

use DevpuraShalin\Security\Contracts\FileScanner;
use DevpuraShalin\Security\Contracts\QuarantineStore;
use DevpuraShalin\Security\Data\FileScanResult;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\DB;

final class QuarantineCommandTest extends TestCase
{
    private string $root;

    protected function setUp(): void
    {
        parent::setUp();
        $this->root = realpath(sys_get_temp_dir()).'/shield-owned-quarantine-commands-'.bin2hex(random_bytes(8));
        config(['security.quarantine.enabled' => true, 'security.quarantine.path' => $this->root, 'security.uploads.allowed' => ['txt' => ['text/plain']]]);
    }

    protected function tearDown(): void
    {
        try {
            if (isset($this->root) && is_dir($this->root)) {
                self::assertTrue(app('files')->deleteDirectory($this->root));
            }
        } finally {
            parent::tearDown();
        }
    }

    public function test_real_console_workflows_are_bounded_scoped_confirmed_and_machine_readable(): void
    {
        $store = app(QuarantineStore::class);
        $file = $store->stage(UploadedFile::fake()->createWithContent('private.txt', 'controlled private bytes'), '0', 'operator');
        $this->artisan('security:quarantine-list', ['--tenant' => '0', '--json' => true])->expectsOutputToContain($file['id'])->assertExitCode(0);
        $this->artisan('security:quarantine-inspect', ['value' => $file['id'], '--tenant' => '0'])->expectsConfirmation('Confirm quarantine-inspect?', false)->assertExitCode(1);
        self::assertSame('pending', $store->find($file['id'], '0')['status']);
        $this->artisan('security:quarantine-inspect', ['value' => $file['id'], '--tenant' => '0', '--force' => true, '--json' => true])->expectsOutputToContain('approved')->assertExitCode(0);
        $this->artisan('security:quarantine-reject', ['value' => $file['id'], '--tenant' => '0', '--force' => true])->assertExitCode(0);
        self::assertSame('rejected', $store->find($file['id'], '0')['status']);
        $this->artisan('security:quarantine-rescan', ['value' => $file['id'], '--tenant' => '0', '--force' => true])->assertExitCode(0);
        $this->artisan('security:quarantine-inspect', ['--all-tenants' => true, '--force' => true, '--limit' => '1', '--json' => true])->assertExitCode(0);
        self::assertSame('approved', $store->find($file['id'], '0')['status']);
        DB::table('security_quarantine')->where('id', $file['id'])->update(['expires' => 0]);
        $this->artisan('security:quarantine-prune', ['--tenant' => 'different-tenant', '--force' => true])->assertExitCode(0);
        self::assertSame(1, DB::table('security_quarantine')->count());
        $this->artisan('security:quarantine-prune', ['--all-tenants' => true, '--force' => true, '--json' => true])->expectsOutputToContain('"deleted": 1')->assertExitCode(0);
        self::assertSame(0, DB::table('security_quarantine')->count());
    }

    public function test_invalid_scopes_ids_and_batch_limits_cannot_mutate_records(): void
    {
        $this->artisan('security:quarantine-list', ['--tenant' => 'one', '--all-tenants' => true])->assertExitCode(2);
        $this->artisan('security:quarantine-list', ['value' => '../outside'])->assertExitCode(2);
        $this->artisan('security:quarantine-inspect', ['--limit' => '26', '--force' => true])->assertExitCode(2);
        $this->artisan('security:quarantine-reject', ['--force' => true])->assertExitCode(2);
        $this->artisan('security:quarantine-prune', ['value' => str_repeat('a', 32), '--force' => true])->assertExitCode(2);
        $this->artisan('security:quarantine-inspect', ['value' => str_repeat('a', 32), '--all-tenants' => true, '--force' => true])->assertExitCode(2);
        self::assertSame(0, DB::table('security_quarantine')->count());
    }

    public function test_configured_reject_policy_does_not_turn_scanner_failure_into_a_success_exit(): void
    {
        config(['security.uploads.scanner_failure' => 'reject']);
        $this->app->bind(FileScanner::class, fn () => new class implements FileScanner
        {
            public function scan(mixed $stream, int $maximumBytes, float $timeout): FileScanResult
            {
                return new FileScanResult('unavailable', 'scanner.timeout');
            }
        });
        $store = app(QuarantineStore::class);
        $file = $store->stage(UploadedFile::fake()->createWithContent('private.txt', 'controlled bytes'), null, 'operator');
        $this->artisan('security:quarantine-inspect', ['value' => $file['id'], '--force' => true, '--json' => true])->expectsOutputToContain('scanner.timeout')->assertExitCode(1);
        self::assertSame('rejected', $store->find($file['id'], null)['status']);
        self::assertFalse($store->find($file['id'], null)['releasable']);
    }

    public function test_optional_native_schedules_have_real_overlap_mutexes_and_explicit_global_scope(): void
    {
        config(['security.quarantine.schedule.scan' => true, 'security.quarantine.schedule.prune' => true]);
        $events = array_values(array_filter(app(Schedule::class)->events(), fn ($event) => str_contains($event->command ?? '', 'security:quarantine-')));
        self::assertCount(2, $events);
        self::assertSame('*/5 * * * *', $events[0]->expression);
        self::assertSame('0 0 * * *', $events[1]->expression);
        foreach ($events as $event) {
            self::assertTrue($event->withoutOverlapping);
            self::assertStringContainsString('--all-tenants --force --json --limit=25', $event->command);
            self::assertTrue($event->mutex->create($event));
            try {
                self::assertFalse($event->mutex->create($event));
            } finally {
                $event->mutex->forget($event);
            }
        }
    }
}
