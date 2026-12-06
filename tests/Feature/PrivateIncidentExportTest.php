<?php

namespace DevpuraShalin\Security\Tests\Feature;

use DevpuraShalin\Security\Contracts\IncidentExportStore;
use DevpuraShalin\Security\Contracts\IncidentStore;
use DevpuraShalin\Security\Jobs\BuildIncidentExport;
use DevpuraShalin\Security\Services\PrivateExportWorkspace;
use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Auth\User;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Queue;
use Illuminate\Support\Facades\Schema;

final class PrivateIncidentExportTest extends TestCase
{
    private string $root;

    private object $originalQueue;

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('security.dashboard.enabled', true);
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->root = realpath(sys_get_temp_dir()).'/shield-export-tests-'.bin2hex(random_bytes(8));
        config(['security.incidents.driver' => 'database', 'security.incidents.exports.enabled' => true, 'security.incidents.exports.path' => $this->root, 'security.incidents.exports.queue_connection' => 'database', 'queue.connections.database.retry_after' => 180]);
        $this->originalQueue = app('queue');
        Queue::fake([BuildIncidentExport::class]);
    }

    protected function tearDown(): void
    {
        if (isset($this->root) && is_dir($this->root)) {
            foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->root, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST) as $file) {
                if ($file->isDir() && ! $file->isLink()) {
                    rmdir($file->getPathname());
                } else {
                    unlink($file->getPathname());
                }
            }
            rmdir($this->root);
        }
        parent::tearDown();
    }

    private function actor(string $name = 'owner'): string
    {
        return app(Redactor::class)->fingerprint($name);
    }

    private function incident(?string $tenant = null): void
    {
        app(IncidentStore::class)->record(['id' => bin2hex(random_bytes(16)), 'tenant' => $tenant, 'identity' => 'subject', 'path_hash' => 'private-path-pseudonym', 'correlation' => 'owned-correlation', 'score' => 90, 'action' => 'monitor', 'rules' => [['rule' => 'fixture.export', 'category' => 'resource', 'score' => 90]], 'occurred_at' => gmdate('c')]);
        DB::table('security_incidents')->where('tenant', $tenant)->update(['resolution' => 'exported-safe-note password="controlled-private-value"']);
    }

    public function test_real_queued_build_is_encrypted_owner_scoped_and_audited_before_private_release(): void
    {
        $this->incident();
        $this->incident('foreign-tenant');
        $store = app(IncidentExportStore::class);
        $request = $store->request(null, $this->actor(), 'json', []);
        Queue::assertPushed(BuildIncidentExport::class, fn ($job) => $job->id === $request['id']);
        self::assertSame('pending', $request['state']);
        $store->process($request['id']);
        $store->process($request['id']);
        $metadata = $store->find($request['id'], null, $this->actor());
        self::assertSame('ready', $metadata['state']);
        self::assertArrayNotHasKey('wrapped_key', $metadata);
        self::assertNull($store->find($request['id'], 'foreign-tenant', $this->actor()));
        self::assertNull($store->find($request['id'], null, $this->actor('another-owner')));
        $row = DB::table('security_incident_exports')->first();
        $cipher = file_get_contents($this->root.'/'.$row->scope.'/'.$row->object.'.qsf');
        self::assertStringNotContainsString('exported-safe-note', $cipher);
        $file = $store->open($request['id'], null, $this->actor());
        try {
            $json = stream_get_contents($file->stream());
            self::assertStringContainsString('exported-safe-note', $json);
            self::assertStringNotContainsString('controlled-private-value', $json);
            self::assertStringNotContainsString('foreign-tenant', $json);
            self::assertCount(1, json_decode($json, true, 16, JSON_THROW_ON_ERROR));
            self::assertSame(1, DB::table('security_audit_logs')->where('action', 'incident.export_download')->count());
        } finally {
            $file->close();
        }
    }

    public function test_expiry_and_capacity_are_bounded_and_pruning_releases_reservations(): void
    {
        $store = app(IncidentExportStore::class);
        $first = $store->request(null, $this->actor(), 'json', []);
        $store->request(null, $this->actor(), 'csv', []);
        try {
            $store->request(null, $this->actor(), 'json', []);
            self::fail('Tenant export quota exceeded.');
        } catch (\RuntimeException) {
            self::assertSame(2, DB::table('security_incident_exports')->count());
        }
        DB::table('security_incident_exports')->update(['expires_at' => '2000-01-01 00:00:00']);
        try {
            $store->process($first['id']);
            self::fail('Expired export built.');
        } catch (\RuntimeException) {
            self::assertSame(2, $store->prune());
        }
        self::assertSame(0, (int) DB::table('security_incident_export_capacity')->value('jobs'));
        self::assertSame(0, (int) DB::table('security_incident_export_capacity')->value('bytes'));
        self::assertSame('pending', $store->request(null, $this->actor(), 'json', [])['state']);
    }

    public function test_receipt_tampering_prevents_download_and_emits_no_download_audit(): void
    {
        $this->incident();
        $store = app(IncidentExportStore::class);
        $request = $store->request(null, $this->actor(), 'json', []);
        $store->process($request['id']);
        DB::table('security_incident_exports')->where('id', $request['id'])->update(['rows' => 99]);
        try {
            $store->open($request['id'], null, $this->actor());
            self::fail('Tampered receipt accepted.');
        } catch (\RuntimeException) {
            self::assertSame(0, DB::table('security_audit_logs')->where('action', 'incident.export_download')->count());
        }
    }

    public function test_host_transactions_cannot_hide_export_admission_and_private_feature_is_opt_in(): void
    {
        $store = app(IncidentExportStore::class);
        DB::beginTransaction();
        try {
            try {
                $store->request(null, $this->actor(), 'json', []);
                self::fail('Host transaction accepted.');
            } catch (\RuntimeException) {
                self::assertSame(0, DB::table('security_incident_exports')->count());
            }
        } finally {
            DB::rollBack();
        }
        config(['security.incidents.exports.enabled' => false]);
        $this->expectException(\RuntimeException::class);
        $store->request(null, $this->actor(), 'json', []);
    }

    public function test_http_routes_reauthorize_every_operation_and_ignore_client_tenant_selection(): void
    {
        $this->incident();
        $this->incident('foreign-tenant');
        $user = new User;
        $user->id = 1;
        $this->actingAs($user);
        Gate::define('exportSecurityIncidents', fn ($user) => false);
        $this->postJson('/security-shield/exports', ['format' => 'json'])->assertForbidden();
        Gate::define('exportSecurityIncidents', fn ($user) => true);
        $id = $this->postJson('/security-shield/exports', ['format' => 'json', 'tenant' => 'foreign-tenant'])->assertStatus(202)->json('id');
        $store = app(IncidentExportStore::class);
        $store->process($id);
        $this->getJson('/security-shield/exports/'.$id)->assertOk()->assertJsonPath('state', 'ready');
        $this->get('/security-shield/exports/'.$id)->assertOk()->assertSee('Download private export');
        $body = $this->get('/security-shield/exports/'.$id.'/download')->assertOk()->assertHeader('X-Content-Type-Options', 'nosniff')->streamedContent();
        self::assertStringNotContainsString('foreign-tenant', $body);
        $other = new User;
        $other->id = 2;
        $this->actingAs($other);
        $this->getJson('/security-shield/exports/'.$id)->assertNotFound();
        $this->get('/security-shield/exports/'.$id.'/download')->assertNotFound();
        $this->postJson('/security-shield/exports/'.$id.'/remove')->assertNotFound();
        $this->actingAs($user);
        Gate::define('exportSecurityIncidents', fn ($user) => false);
        $this->get('/security-shield/exports/'.$id.'/download')->assertForbidden();
        Gate::define('exportSecurityIncidents', fn ($user) => true);
        $this->postJson('/security-shield/exports/'.$id.'/remove')->assertOk()->assertJsonPath('removed', true);
        $this->getJson('/security-shield/exports/'.$id)->assertNotFound();
    }

    public function test_active_download_prevents_deletion_and_releasing_it_restores_capacity(): void
    {
        $this->incident();
        $store = app(IncidentExportStore::class);
        $record = $store->request(null, $this->actor(), 'csv', []);
        $store->process($record['id']);
        $file = $store->open($record['id'], null, $this->actor());
        try {
            self::assertFalse($store->remove($record['id'], null, $this->actor()));
            self::assertSame(1, (int) DB::table('security_incident_export_capacity')->value('jobs'));
        } finally {
            $file->close();
        }
        self::assertTrue($store->remove($record['id'], null, $this->actor()));
        self::assertNull($store->find($record['id'], null, $this->actor()));
        self::assertSame(0, (int) DB::table('security_incident_export_capacity')->value('jobs'));
    }

    public function test_synchronous_or_short_visibility_queues_are_rejected_before_admission(): void
    {
        $store = app(IncidentExportStore::class);
        foreach ([['sync', 180], ['database', 90]] as [$driver,$retry]) {
            config(['queue.connections.database.driver' => $driver, 'queue.connections.database.retry_after' => $retry]);
            try {
                $store->request(null, $this->actor(), 'json', []);
                self::fail('Unsafe queue admitted.');
            } catch (\RuntimeException) {
                self::assertSame(0, DB::table('security_incident_exports')->count());
            }
        }
    }

    public function test_actual_database_queue_worker_builds_and_acknowledges_the_export(): void
    {
        $this->incident();
        Schema::create('security_export_fixture_jobs', function (Blueprint $table) {
            $table->id();
            $table->string('queue')->index();
            $table->longText('payload');
            $table->unsignedTinyInteger('attempts');
            $table->unsignedInteger('reserved_at')->nullable();
            $table->unsignedInteger('available_at');
            $table->unsignedInteger('created_at');
        });
        try {
            config(['queue.connections.database.table' => 'security_export_fixture_jobs']);
            Queue::swap($this->originalQueue);
            $store = app(IncidentExportStore::class);
            $record = $store->request(null, $this->actor(), 'json', []);
            self::assertSame(1, DB::table('security_export_fixture_jobs')->count());
            self::assertStringNotContainsString('controlled-private-value', DB::table('security_export_fixture_jobs')->value('payload'));
            $this->artisan('queue:work', ['connection' => 'database', '--queue' => 'security', '--once' => true, '--timeout' => 90, '--tries' => 3])->assertExitCode(0);
            self::assertSame('ready', $store->find($record['id'], null, $this->actor())['state']);
            self::assertSame(0, DB::table('security_export_fixture_jobs')->count());
        } finally {
            Schema::dropIfExists('security_export_fixture_jobs');
        }
    }

    public function test_real_prune_command_and_optional_schedule_use_bounded_overlap_protection(): void
    {
        $record = app(IncidentExportStore::class)->request(null, $this->actor(), 'json', []);
        DB::table('security_incident_exports')->where('id', $record['id'])->update(['expires_at' => '2000-01-01 00:00:00']);
        $this->artisan('security:incident-exports-prune')->expectsConfirmation('Confirm incident-exports-prune?', false)->assertExitCode(1);
        self::assertSame(1, DB::table('security_incident_exports')->count());
        $this->artisan('security:incident-exports-prune', ['--force' => true, '--limit' => 'invalid'])->assertExitCode(2);
        $this->artisan('security:incident-exports-prune', ['--force' => true, '--limit' => '25', '--json' => true])->assertExitCode(0);
        self::assertSame(0, DB::table('security_incident_exports')->count());
        config(['security.incidents.exports.schedule_prune' => true]);
        $events = array_values(array_filter(app(Schedule::class)->events(), fn ($event) => str_contains($event->command ?? '', 'security:incident-exports-prune')));
        self::assertCount(1, $events);
        self::assertSame('0 * * * *', $events[0]->expression);
        self::assertTrue($events[0]->withoutOverlapping);
        self::assertTrue($events[0]->mutex->create($events[0]));
        try {
            self::assertFalse($events[0]->mutex->create($events[0]));
        } finally {
            $events[0]->mutex->forget($events[0]);
        }
    }

    public function test_plaintext_workspace_is_unlinked_before_any_export_bytes_are_written(): void
    {
        $stream = PrivateExportWorkspace::open();
        try {
            $path = stream_get_meta_data($stream)['uri'];
            self::assertFileDoesNotExist($path);
            self::assertSame(0, fstat($stream)['nlink']);
            self::assertSame(0600, fstat($stream)['mode'] & 0777);
            fwrite($stream, 'controlled private export bytes');
            rewind($stream);
            self::assertSame('controlled private export bytes', stream_get_contents($stream));
            self::assertFileDoesNotExist($path);
        } finally {
            fclose($stream);
        }
    }

    public function test_closing_a_workspace_does_not_delete_a_replacement_at_its_former_name(): void
    {
        $stream = PrivateExportWorkspace::open();
        $path = stream_get_meta_data($stream)['uri'];
        try {
            file_put_contents($path, 'owned replacement fixture');
            fclose($stream);
            $stream = null;
            self::assertSame('owned replacement fixture', file_get_contents($path));
        } finally {
            if (is_resource($stream)) {
                fclose($stream);
            }
            if (is_file($path)) {
                unlink($path);
            }
        }
    }

    public function test_invalid_public_storage_fails_the_job_without_leaving_a_fictitious_active_worker(): void
    {
        $store = app(IncidentExportStore::class);
        $record = $store->request(null, $this->actor(), 'json', []);
        config(['security.incidents.exports.path' => public_path()]);
        try {
            $store->process($record['id']);
            self::fail('Public export storage accepted.');
        } catch (\RuntimeException) {
            self::assertSame('failed', $store->find($record['id'], null, $this->actor())['state']);
            self::assertSame(1, (int) DB::table('security_incident_export_capacity')->value('jobs'));
            self::assertSame(0, DB::table('security_audit_logs')->where('action', 'incident.export_ready')->count());
        }
    }

    public function test_global_reservations_remain_bounded_across_many_trusted_tenants(): void
    {
        $store = app(IncidentExportStore::class);
        for ($index = 0; $index < 8; $index++) {
            $store->request('tenant-'.$index, $this->actor(), 'json', []);
        }
        try {
            $store->request('tenant-overflow', $this->actor(), 'json', []);
            self::fail('Application quota exceeded.');
        } catch (\RuntimeException) {
            self::assertSame(8, DB::table('security_incident_exports')->count());
            self::assertSame(8, (int) DB::table('security_incident_export_capacity')->value('jobs'));
            self::assertSame(8 * 33565216, (int) DB::table('security_incident_export_capacity')->value('bytes'));
        }
    }

    public function test_sdk_rejects_forged_owners_invalid_tenants_paths_formats_and_prune_budgets(): void
    {
        $store = app(IncidentExportStore::class);
        foreach ([
            fn () => $store->request(null, 'forged-owner', 'json', []),
            fn () => $store->request("tenant\nforged", $this->actor(), 'json', []),
            fn () => $store->request(null, $this->actor(), 'html', []),
            fn () => $store->find('../outside', null, $this->actor()),
            fn () => $store->prune(101),
        ] as $operation) {
            try {
                $operation();
                self::fail('Invalid private export boundary accepted.');
            } catch (\InvalidArgumentException) {
                self::assertSame(0, DB::table('security_incident_exports')->count());
            }
        }
    }

    public function test_key_provider_failure_cannot_leak_the_raw_export_key_through_exception_arguments(): void
    {
        $this->incident();
        $store = app(IncidentExportStore::class);
        $record = $store->request(null, $this->actor(), 'json', []);
        $provider = new class
        {
            public string $captured = '';

            public function encryptString(string $value): string
            {
                $this->captured = $value;
                throw new \RuntimeException('Controlled provider failure: '.$value);
            }
        };
        Crypt::swap($provider);
        $previous = ini_set('zend.exception_ignore_args', '0');
        try {
            try {
                $store->process($record['id']);
                self::fail('Unavailable key provider accepted.');
            } catch (\RuntimeException $error) {
                self::assertNotSame('', $provider->captured);
                self::assertNull($error->getPrevious());
                self::assertStringNotContainsString($provider->captured, $error->getMessage().$error->getTraceAsString());
                self::assertStringNotContainsString(substr($provider->captured, 0, 12), $error->getTraceAsString());
                self::assertNotContains('encryptString', array_column($error->getTrace(), 'function'));
                self::assertSame('failed', $store->find($record['id'], null, $this->actor())['state']);
                self::assertSame([], glob($this->root.'/*/*.qsf'));
            }
        } finally {
            ini_set('zend.exception_ignore_args', $previous);
        }
    }

    public function test_tampered_ciphertext_cannot_release_plaintext_or_leave_a_decrypted_workspace(): void
    {
        $this->incident();
        $store = app(IncidentExportStore::class);
        $record = $store->request(null, $this->actor(), 'json', []);
        $store->process($record['id']);
        $row = DB::table('security_incident_exports')->first();
        $path = $this->root.'/'.$row->scope.'/'.$row->object.'.qsf';
        $cipher = file_get_contents($path);
        $cipher[strlen($cipher) - 1] = chr(ord($cipher[strlen($cipher) - 1]) ^ 1);
        file_put_contents($path, $cipher);
        try {
            $store->open($record['id'], null, $this->actor());
            self::fail('Tampered ciphertext released.');
        } catch (\RuntimeException) {
            self::assertSame([], glob($this->root.'/*/*.working'));
            self::assertSame(0, DB::table('security_audit_logs')->where('action', 'incident.export_download')->count());
        }
    }

    public function test_download_audit_failure_closes_plaintext_before_any_reader_can_be_returned(): void
    {
        $this->incident();
        $store = app(IncidentExportStore::class);
        $record = $store->request(null, $this->actor(), 'json', []);
        $store->process($record['id']);
        Schema::drop('security_audit_logs');
        try {
            $store->open($record['id'], null, $this->actor());
            self::fail('Unaudited reader released.');
        } catch (QueryException) {
            self::assertSame([], glob($this->root.'/*/*.working'));
            self::assertSame(1, (int) DB::table('security_incident_export_capacity')->value('jobs'));
        }
    }

    public function test_expired_artifact_cannot_be_reopened_and_active_reader_retains_its_reservation(): void
    {
        $this->incident();
        $store = app(IncidentExportStore::class);
        $record = $store->request(null, $this->actor(), 'json', []);
        $store->process($record['id']);
        $file = $store->open($record['id'], null, $this->actor());
        try {
            DB::table('security_incident_exports')->update(['expires_at' => '2000-01-01 00:00:00']);
            self::assertSame('expired', $store->find($record['id'], null, $this->actor())['state']);
            try {
                $store->open($record['id'], null, $this->actor());
                self::fail('Expired artifact reopened.');
            } catch (\RuntimeException) {
                self::assertSame(0, $store->prune());
                self::assertSame(1, (int) DB::table('security_incident_export_capacity')->value('jobs'));
            }
        } finally {
            $file->close();
        }
        self::assertSame(1, $store->prune());
        self::assertSame(0, (int) DB::table('security_incident_export_capacity')->value('jobs'));
    }
}
