<?php

namespace DevpuraShalin\Security\Tests\Feature;

use DevpuraShalin\Security\Contracts\IncidentArchiveStore;
use DevpuraShalin\Security\Contracts\IncidentStore;
use DevpuraShalin\Security\Services\IncidentArchiveManifest;
use DevpuraShalin\Security\Services\IncidentArchiveWriter;
use DevpuraShalin\Security\Services\IncidentDatabase;
use DevpuraShalin\Security\Services\IncidentRetention;
use DevpuraShalin\Security\Services\IncidentScope;
use DevpuraShalin\Security\Services\PrivateExportWorkspace;
use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

final class IncidentRetentionTest extends TestCase
{
    private string $root;

    protected function setUp(): void
    {
        parent::setUp();
        $this->root = realpath(sys_get_temp_dir()).'/shield-archive-tests-'.bin2hex(random_bytes(8));
        config(['security.incidents.driver' => 'database', 'security.incidents.retention_mode' => 'archive', 'security.incidents.archive.enabled' => true, 'security.incidents.archive.path' => $this->root]);
    }

    protected function tearDown(): void
    {
        if (isset($this->root) && is_dir($this->root)) {
            foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->root, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST) as $file) {
                $file->isDir() && ! $file->isLink() ? rmdir($file->getPathname()) : unlink($file->getPathname());
            }
            rmdir($this->root);
        }
        parent::tearDown();
    }

    private function incident(?string $tenant = null, string $id = 'event', string $time = '2026-01-01T00:35:00Z'): void
    {
        app(IncidentStore::class)->record(['id' => $id, 'tenant' => $tenant, 'identity' => 'subject', 'path_hash' => 'private-path-pseudonym', 'score' => 90, 'action' => 'monitor', 'rules' => [['rule' => 'fixture.archive', 'category' => 'resource', 'score' => 90]], 'occurred_at' => $time]);
    }

    private function expire(): void
    {
        DB::table('security_incidents')->update(['recorded_at' => gmdate('Y-m-d H:i:s', time() - 40 * 86400)]);
    }

    private function capture(): array
    {
        $db = IncidentDatabase::connection(true);
        $id = bin2hex(random_bytes(16));
        $stream = PrivateExportWorkspace::open();
        $capture = app(IncidentArchiveWriter::class)->write($db, $db->table('security_incidents')->whereNull('tenant')->pluck('id')->all(), null, $id, $stream, hrtime(true) / 1e9 + 30);
        $db->table('security_incident_retention_batches')->insert(['id' => $id, 'scope' => IncidentScope::application(), 'state' => 'captured', 'tenant' => null, 'manifest' => json_encode($capture['manifest'], JSON_THROW_ON_ERROR), 'digest' => $capture['digest'], 'bytes' => $capture['bytes'], 'created_at' => $db->raw('CURRENT_TIMESTAMP')]);

        return [$stream, $capture];
    }

    public function test_queued_event_timestamps_are_utc_ordered_and_receipt_time_prevents_premature_pruning(): void
    {
        $this->incident();
        $this->incident(null, 'older', '2026-01-01T01:10:00+01:00');
        $this->incident(null, 'same', '2025-12-31T19:35:00-05:00');
        self::assertSame(1, DB::table('security_incidents')->count());
        $row = DB::table('security_incidents')->first();
        self::assertSame('2026-01-01 00:10:00', $row->first_seen);
        self::assertSame('2026-01-01 00:35:00', $row->last_seen);
        self::assertSame(3, (int) $row->occurrences);
        self::assertNotNull($row->recorded_at);
        self::assertSame(0, app(IncidentRetention::class)->run()['deleted']);
        self::assertSame(0, DB::table('security_incident_archives')->count());
    }

    public function test_retention_commits_only_after_authenticated_private_archive_and_keeps_tenants_separate(): void
    {
        $this->incident();
        $this->incident('other');
        $this->expire();
        DB::table('security_incidents')->whereNull('tenant')->update(['resolution' => 'review-note password="controlled-private-value"']);
        $result = app(IncidentRetention::class)->run();
        self::assertSame(1, $result['deleted']);
        self::assertSame(1, $result['archived']);
        self::assertSame(1, DB::table('security_incidents')->where('tenant', 'other')->count());
        self::assertSame('committed', DB::table('security_incident_retention_batches')->value('state'));
        self::assertSame(0, DB::table('security_incident_occurrences')->whereNull('tenant')->count());
        $store = app(IncidentArchiveStore::class);
        self::assertNull($store->find($result['archive_id'], 'other'));
        $file = $store->open($result['archive_id'], null, app(Redactor::class)->fingerprint('operator'));
        try {
            $json = stream_get_contents($file->stream());
            self::assertSame(0, fstat($file->stream())['nlink']);
            self::assertSame([], glob($this->root.'/*/*.working'));
            $data = json_decode($json, true, 16, JSON_THROW_ON_ERROR);
            self::assertCount(1, $data['records']);
            self::assertCount(1, $data['records'][0]['occurrences']);
            self::assertSame(0, $data['records'][0]['missing_individual_records']);
            self::assertStringNotContainsString('controlled-private-value', $json);
            self::assertFalse($store->remove($result['archive_id'], null, app(Redactor::class)->fingerprint('operator')));
        } finally {
            $file->close();
        }
        $row = DB::table('security_incident_archives')->first();
        self::assertStringNotContainsString('review-note', file_get_contents($this->root.'/'.$row->scope.'/'.$row->id.'.qsf'));
        self::assertSame(1, $store->prune());
        self::assertTrue($store->remove($row->id, null, app(Redactor::class)->fingerprint('operator')));
        self::assertSame(0, (int) DB::table('security_incident_archive_capacity')->value('records'));
    }

    public function test_published_batch_is_recovered_without_duplicating_archives(): void
    {
        $this->incident();
        $this->expire();
        [$stream,$capture] = $this->capture();
        try {
            $store = app(IncidentArchiveStore::class);
            $archive = $store->put($stream, $capture['bytes'], $capture['digest'], $capture['manifest'], null, app(Redactor::class)->fingerprint('operator'));
            self::assertSame($archive['id'], $store->put($stream, $capture['bytes'], $capture['digest'], $capture['manifest'], null, app(Redactor::class)->fingerprint('operator'))['id']);
            self::assertSame(0, $store->prune());
            $result = app(IncidentRetention::class)->run();
            self::assertSame($archive['id'], $result['archive_id']);
            self::assertSame(1, $result['deleted']);
            self::assertSame(1, DB::table('security_incident_archives')->count());
        } finally {
            fclose($stream);
        }
    }

    public function test_tampered_ciphertext_never_authorizes_deletion(): void
    {
        $this->incident();
        $this->expire();
        [$stream,$capture] = $this->capture();
        try {
            $archive = app(IncidentArchiveStore::class)->put($stream, $capture['bytes'], $capture['digest'], $capture['manifest'], null, app(Redactor::class)->fingerprint('operator'));
            file_put_contents($this->root.'/'.IncidentScope::application().'/'.$archive['id'].'.qsf', 'corrupt');
            try {
                app(IncidentRetention::class)->run();
                self::fail('Corrupted archive authorized deletion.');
            } catch (\RuntimeException) {
                self::assertSame(1, DB::table('security_incidents')->count());
                self::assertSame('captured', DB::table('security_incident_retention_batches')->value('state'));
            }
        } finally {
            fclose($stream);
        }
    }

    public function test_active_host_transaction_is_refused_without_mutating_business_work(): void
    {
        DB::beginTransaction();
        try {
            app(IncidentRetention::class)->run();
            self::fail('Retention reused a host transaction.');
        } catch (\RuntimeException) {
            self::assertSame(1, DB::transactionLevel());
        } finally {
            DB::rollBack();
        }
    }

    public function test_capture_preserves_long_review_history_and_legacy_missing_occurrence_counts(): void
    {
        $this->incident();
        $row = DB::table('security_incidents')->first();
        DB::table('security_incidents')->update(['occurrences' => 7, 'event_times_verified' => false]);
        $note = str_repeat('Reviewed record. ', 90);
        DB::table('security_incident_history')->insert(['incident_id' => $row->id, 'application_scope' => IncidentScope::application(), 'revision' => 1, 'actor' => app(Redactor::class)->fingerprint('operator'), 'status' => 'under_review', 'details' => json_encode(['before' => 'new', 'after' => 'under_review', 'resolution' => $note], JSON_THROW_ON_ERROR), 'format_version' => 2, 'created_at' => now()]);
        [$stream,$capture] = $this->capture();
        try {
            rewind($stream);
            $data = json_decode(stream_get_contents($stream), true, 16, JSON_THROW_ON_ERROR);
            self::assertSame(6, $data['records'][0]['missing_individual_records']);
            self::assertSame('legacy_or_mixed', $data['records'][0]['aggregate']['timestamp_basis']);
            self::assertSame($note, $data['records'][0]['history'][0]['details']['resolution']);
            self::assertSame(1, $capture['manifest']['records'][0]['history_rows']);
        } finally {
            fclose($stream);
        }
    }

    public function test_archive_capacity_and_private_pagination_are_bounded(): void
    {
        $this->incident();
        config(['security.incidents.archive.max_records' => 1, 'security.incidents.archive.max_tenant_records' => 1]);
        [$stream,$capture] = $this->capture();
        $store = app(IncidentArchiveStore::class);
        $actor = app(Redactor::class)->fingerprint('operator');
        try {
            $first = $store->put($stream, $capture['bytes'], $capture['digest'], $capture['manifest'], null, $actor);
            $page = $store->listing(null, 1);
            self::assertCount(1, $page['items']);
            self::assertSame($first['id'], $page['next']);
            self::assertSame([], $store->listing(null, 1, $first['id'])['items']);
            self::assertSame([], $store->listing('foreign')['items']);
            [$secondStream,$second] = $this->capture();
            try {
                $store->put($secondStream, $second['bytes'], $second['digest'], $second['manifest'], null, $actor);
                self::fail('Archive capacity exceeded.');
            } catch (\RuntimeException $error) {
                self::assertSame('Private archive capacity exhausted.', $error->getMessage());
                self::assertSame(1, (int) DB::table('security_incident_archive_capacity')->value('records'));
            } finally {
                fclose($secondStream);
            }
        } finally {
            fclose($stream);
        }
    }

    public function test_changed_input_fails_publication_and_safe_prune_releases_failed_reservation(): void
    {
        $this->incident();
        [$stream,$capture] = $this->capture();
        $store = app(IncidentArchiveStore::class);
        try {
            rewind($stream);
            fwrite($stream, 'X');
            try {
                $store->put($stream, $capture['bytes'], $capture['digest'], $capture['manifest'], null, app(Redactor::class)->fingerprint('operator'));
                self::fail('Changed input published.');
            } catch (\RuntimeException $error) {
                self::assertSame('Archive input changed during publication.', $error->getMessage());
                self::assertSame('failed', DB::table('security_incident_archives')->value('state'));
                self::assertSame(1, $store->prune());
                self::assertSame(0, (int) DB::table('security_incident_archive_capacity')->value('records'));
                self::assertSame(1, DB::table('security_incidents')->count());
            }
        } finally {
            fclose($stream);
        }
    }

    public function test_storage_relocation_and_receipt_tampering_cannot_release_archive_bytes(): void
    {
        $this->incident();
        [$stream,$capture] = $this->capture();
        $store = app(IncidentArchiveStore::class);
        $actor = app(Redactor::class)->fingerprint('operator');
        try {
            $archive = $store->put($stream, $capture['bytes'], $capture['digest'], $capture['manifest'], null, $actor);
            config(['security.incidents.archive.path' => $this->root.'-moved']);
            try {
                $store->open($archive['id'], null, $actor);
                self::fail('Relocated artifact opened.');
            } catch (\RuntimeException $error) {
                self::assertSame('Archive storage binding changed.', $error->getMessage());
            } finally {
                config(['security.incidents.archive.path' => $this->root]);
                if (is_dir($this->root.'-moved')) {
                    rmdir($this->root.'-moved');
                }
            }
            DB::table('security_incident_archives')->update(['receipt' => str_repeat('0', 64)]);
            try {
                $store->open($archive['id'], null, $actor);
                self::fail('Tampered receipt opened.');
            } catch (\RuntimeException $error) {
                self::assertSame('Archive receipt changed.', $error->getMessage());
                self::assertSame([], glob($this->root.'/*/*.working'));
            }
        } finally {
            fclose($stream);
        }
    }

    public function test_archive_expiry_uses_deletion_commit_time_and_never_capture_time(): void
    {
        $this->incident();
        $this->expire();
        $result = app(IncidentRetention::class)->run();
        // Re-signing is unnecessary for pruning, which does not release bytes.
        DB::table('security_incident_archives')->update(['created_at' => '2000-01-01 00:00:00']);
        $store = app(IncidentArchiveStore::class);
        self::assertSame(0, $store->prune());
        DB::table('security_incident_retention_batches')->update(['committed_at' => '2000-01-01 00:00:00']);
        self::assertSame(1, $store->prune());
        self::assertNull($store->find($result['archive_id'], null));
    }

    public function test_audit_failure_rolls_back_database_deletion_and_keeps_the_published_archive(): void
    {
        $this->incident();
        $this->expire();
        [$stream,$capture] = $this->capture();
        try {
            app(IncidentArchiveStore::class)->put($stream, $capture['bytes'], $capture['digest'], $capture['manifest'], null, app(Redactor::class)->fingerprint('operator'));
            Schema::drop('security_audit_logs');
            try {
                app(IncidentRetention::class)->run();
                self::fail('Unaudited deletion committed.');
            } catch (QueryException) {
                self::assertSame(1, DB::table('security_incidents')->count());
                self::assertSame('ready', DB::table('security_incident_archives')->value('state'));
                self::assertSame('captured', DB::table('security_incident_retention_batches')->value('state'));
                self::assertSame([], glob($this->root.'/*/*.working'));
            }
        } finally {
            fclose($stream);
        }
    }

    public function test_expired_maintenance_lease_can_be_recovered_and_active_owner_cannot_be_stolen(): void
    {
        DB::table('security_incident_maintenance')->insert(['scope' => IncidentScope::application(), 'owner' => str_repeat('a', 32), 'lease_until' => gmdate('Y-m-d H:i:s', time() + 120)]);
        try {
            app(IncidentRetention::class)->run();
            self::fail('Active maintenance owner stolen.');
        } catch (\RuntimeException $error) {
            self::assertSame('Incident retention is already running.', $error->getMessage());
        }
        DB::table('security_incident_maintenance')->update(['lease_until' => '2000-01-01 00:00:00']);
        self::assertSame(0, app(IncidentRetention::class)->run()['deleted']);
        self::assertNull(DB::table('security_incident_maintenance')->value('owner'));
    }

    public function test_changed_incident_abandons_old_proof_and_next_run_archives_current_state(): void
    {
        $this->incident();
        $this->expire();
        [$stream,$capture] = $this->capture();
        try {
            app(IncidentArchiveStore::class)->put($stream, $capture['bytes'], $capture['digest'], $capture['manifest'], null, app(Redactor::class)->fingerprint('operator'));
            DB::table('security_incidents')->update(['resolution' => 'Changed after snapshot', 'revision' => 1]);
            $result = app(IncidentRetention::class)->run();
            self::assertTrue($result['stale']);
            self::assertSame(0, $result['deleted']);
            self::assertSame('abandoned', DB::table('security_incident_retention_batches')->value('state'));
            self::assertSame(1, app(IncidentRetention::class)->run()['deleted']);
            self::assertSame(2, DB::table('security_incident_archives')->count());
        } finally {
            fclose($stream);
        }
    }

    public function test_archive_removal_audit_outage_preserves_ciphertext_and_capacity(): void
    {
        $this->incident();
        [$stream,$capture] = $this->capture();
        $actor = app(Redactor::class)->fingerprint('operator');
        $store = app(IncidentArchiveStore::class);
        try {
            $archive = $store->put($stream, $capture['bytes'], $capture['digest'], $capture['manifest'], null, $actor);
            Schema::drop('security_audit_logs');
            try {
                $store->remove($archive['id'], null, $actor);
                self::fail('Unaudited ciphertext removal.');
            } catch (QueryException) {
                self::assertFileExists($this->root.'/'.IncidentScope::application().'/'.$archive['id'].'.qsf');
                self::assertSame('ready', DB::table('security_incident_archives')->value('state'));
                self::assertSame(1, (int) DB::table('security_incident_archive_capacity')->value('records'));
            }
        } finally {
            fclose($stream);
        }
    }

    public function test_optional_schedules_and_console_maintenance_have_explicit_bounded_arguments(): void
    {
        config(['security.incidents.schedule_prune' => true, 'security.incidents.archive.schedule_prune' => true]);
        $schedule = app(Schedule::class);
        $names = array_map(fn ($event) => $event->description, $schedule->events());
        self::assertContains('security-incidents-prune', $names);
        self::assertContains('security-incident-archives-prune', $names);
        $this->artisan('security:incident-archives-prune')->expectsConfirmation('Confirm incident-archives-prune?', false)->assertExitCode(1);
        $this->artisan('security:incident-archives-prune', ['--force' => true, '--limit' => 'bad'])->assertExitCode(2);
        $this->artisan('security:incident-archives-prune', ['--force' => true, '--json' => true])->assertExitCode(0);
        $this->artisan('security:prune', ['--force' => true, '--limit' => 'bad'])->assertExitCode(2);
        $this->artisan('security:prune', ['--force' => true, '--tenant' => 'tenant', '--all-tenants' => true])->assertExitCode(2);
    }

    public function test_foreign_linked_occurrence_aborts_archive_capture_before_publication(): void
    {
        $this->incident();
        $this->expire();
        DB::table('security_incident_occurrences')->update(['tenant' => 'foreign']);
        try {
            app(IncidentRetention::class)->run();
            self::fail('Foreign history archived.');
        } catch (\RuntimeException $error) {
            self::assertSame('Archive occurrence ownership or budget invalid.', $error->getMessage());
            self::assertSame(1, DB::table('security_incidents')->count());
            self::assertSame(0, DB::table('security_incident_archives')->count());
        }
    }

    public function test_archive_admission_rejects_invalid_proofs_scope_and_resource_budgets(): void
    {
        $this->incident();
        [$stream,$capture] = $this->capture();
        $actor = app(Redactor::class)->fingerprint('operator');
        $store = app(IncidentArchiveStore::class);
        $invalid = $capture['manifest'];
        $invalid['records'][0]['fingerprint'] = 'bad';
        $missing = $capture['manifest'];
        $missing['batch_id'] = str_repeat('a', 32);
        $operations = [
            fn () => $store->put($stream, 0, $capture['digest'], $capture['manifest'], null, $actor),
            fn () => $store->put($stream, $capture['bytes'], $capture['digest'], $capture['manifest'], null, $actor, 0),
            fn () => $store->put($stream, $capture['bytes'], $capture['digest'], $invalid, null, $actor),
            fn () => $store->put($stream, $capture['bytes'], $capture['digest'], $missing, null, $actor),
            fn () => $store->put($stream, $capture['bytes'], $capture['digest'], $capture['manifest'], "foreign\ntenant", $actor),
            fn () => $store->find('../private', null),
            fn () => $store->listing(null, 0),
            fn () => $store->listing(null, 25, str_repeat('a', 32)),
            fn () => $store->open(str_repeat('a', 32), null, $actor),
            fn () => $store->prune(0),
        ];
        try {
            foreach ($operations as $operation) {
                try {
                    $operation();
                    self::fail('Invalid private archive operation accepted.');
                } catch (\InvalidArgumentException|\RuntimeException $error) {
                    self::assertNotSame('', $error->getMessage());
                }
            }
            self::assertSame(0, DB::table('security_incident_archives')->count());
        } finally {
            fclose($stream);
        }
    }

    public function test_history_added_after_capture_prevents_deletion_even_if_parent_is_unchanged(): void
    {
        $this->incident();
        $this->expire();
        [$stream,$capture] = $this->capture();
        try {
            app(IncidentArchiveStore::class)->put($stream, $capture['bytes'], $capture['digest'], $capture['manifest'], null, app(Redactor::class)->fingerprint('operator'));
            DB::table('security_incident_history')->insert(['incident_id' => DB::table('security_incidents')->value('id'), 'application_scope' => IncidentScope::application(), 'revision' => 1, 'actor' => app(Redactor::class)->fingerprint('operator'), 'status' => 'under_review', 'details' => '{}', 'created_at' => now()]);
            self::assertTrue(app(IncidentRetention::class)->run()['stale']);
            self::assertSame(1, DB::table('security_incidents')->count());
        } finally {
            fclose($stream);
        }
    }

    public function test_failed_capture_does_not_publish_partial_json_or_delete_source_records(): void
    {
        $this->incident();
        $this->expire();
        DB::table('security_incidents')->update(['payload' => '{"password":"controlled-private-value",']);
        try {
            app(IncidentRetention::class)->run();
            self::fail('Malformed stored metadata archived.');
        } catch (\RuntimeException $error) {
            self::assertSame('Invalid archived metadata.', $error->getMessage());
            self::assertNull($error->getPrevious());
            self::assertSame(1, DB::table('security_incidents')->count());
            self::assertSame(0, DB::table('security_incident_retention_batches')->count());
        }
    }

    public function test_archive_manifest_cannot_forge_protocol_counts_or_duplicate_record_proofs(): void
    {
        $this->incident();
        [$stream,$capture] = $this->capture();
        try {
            $base = $capture['manifest'];
            $protocol = $base;
            $protocol['protocol'] = 2;
            $count = $base;
            $count['records'][0]['history_rows'] = '1';
            $duplicate = $base;
            $duplicate['records'][] = $duplicate['records'][0];
            $budget = $base;
            $budget['records'][0]['history_rows'] = 10000;
            $second = $budget['records'][0];
            $second['id'] = 'other-record';
            $budget['records'][] = $second;
            foreach ([$protocol, $count, $duplicate, $budget] as $invalid) {
                try {
                    IncidentArchiveManifest::validate($invalid, null);
                    self::fail('Forged manifest accepted.');
                } catch (\InvalidArgumentException $error) {
                    self::assertNotSame('', $error->getMessage());
                }
            }
            try {
                IncidentArchiveManifest::integer('-1');
                self::fail('Negative persisted count accepted.');
            } catch (\RuntimeException $error) {
                self::assertSame('Invalid persisted incident counter.', $error->getMessage());
            }
        } finally {
            fclose($stream);
        }
    }

    public function test_archive_reader_cannot_be_serialized_or_debugged_into_private_material(): void
    {
        $this->incident();
        $this->expire();
        $result = app(IncidentRetention::class)->run();
        $file = app(IncidentArchiveStore::class)->open($result['archive_id'], null, app(Redactor::class)->fingerprint('operator'));
        try {
            self::assertSame(['private_archive' => true], $file->__debugInfo());
            foreach ([fn () => serialize($file), fn () => json_encode($file, JSON_THROW_ON_ERROR)] as $operation) {
                try {
                    $operation();
                    self::fail('Private reader serialized.');
                } catch (\LogicException $error) {
                    self::assertNotSame('', $error->getMessage());
                }
            }
        } finally {
            $file->close();
        }
    }

    public function test_expired_publication_lease_never_marks_an_archive_ready(): void
    {
        $this->incident();
        [$stream,$capture] = $this->capture();
        $encryptor = Crypt::getFacadeRoot();
        Crypt::shouldReceive('encryptString')->once()->andReturnUsing(function ($value) use ($encryptor) {
            DB::table('security_incident_archives')->update(['lease_until' => '2000-01-01 00:00:00']);

            return $encryptor->encryptString($value);
        });
        try {
            try {
                app(IncidentArchiveStore::class)->put($stream, $capture['bytes'], $capture['digest'], $capture['manifest'], null, app(Redactor::class)->fingerprint('operator'));
                self::fail('Expired publisher became ready.');
            } catch (\RuntimeException $error) {
                self::assertSame('Archive publication lease expired.', $error->getMessage());
                self::assertSame('failed', DB::table('security_incident_archives')->value('state'));
                self::assertSame(1, DB::table('security_incidents')->count());
            }
        } finally {
            fclose($stream);
        }
    }

    public function test_invalid_persisted_archive_metadata_is_rejected_without_raw_json_exception_arguments(): void
    {
        $this->incident();
        [$stream,$capture] = $this->capture();
        $store = app(IncidentArchiveStore::class);
        try {
            $archive = $store->put($stream, $capture['bytes'], $capture['digest'], $capture['manifest'], null, app(Redactor::class)->fingerprint('operator'));
            foreach (['{"password":"controlled-private-value",', 'null'] as $bad) {
                DB::table('security_incident_archives')->update(['manifest' => $bad]);
                try {
                    $store->find($archive['id'], null);
                    self::fail('Corrupt metadata accepted.');
                } catch (\RuntimeException $error) {
                    self::assertSame('Invalid persisted archive manifest.', $error->getMessage());
                    self::assertNull($error->getPrevious());
                }
            }
        } finally {
            fclose($stream);
        }
    }

    public function test_capture_refuses_wrong_decision_missing_records_and_expired_deadline(): void
    {
        $this->incident();
        $db = IncidentDatabase::connection(true);
        $writer = app(IncidentArchiveWriter::class);
        $id = $db->table('security_incidents')->value('id');
        $stream = PrivateExportWorkspace::open();
        try {
            foreach ([[], ['../private'], [$id, $id]] as $ids) {
                try {
                    $writer->write($db, $ids, null, bin2hex(random_bytes(16)), $stream, hrtime(true) / 1e9 + 30);
                    self::fail('Invalid capture admitted.');
                } catch (\InvalidArgumentException $error) {
                    self::assertNotSame('', $error->getMessage());
                }
            }
            foreach ([[['missing'], 30], [[$id], -1]] as [$ids,$seconds]) {
                try {
                    $writer->write($db, $ids, null, bin2hex(random_bytes(16)), $stream, hrtime(true) / 1e9 + $seconds);
                    self::fail('Incomplete capture accepted.');
                } catch (\RuntimeException $error) {
                    self::assertNotSame('', $error->getMessage());
                }
            }
            DB::table('security_incidents')->update(['score' => 1]);
            try {
                $writer->write($db, [$id], null, bin2hex(random_bytes(16)), $stream, hrtime(true) / 1e9 + 30);
                self::fail('Inconsistent decision accepted.');
            } catch (\RuntimeException $error) {
                self::assertSame('Archive aggregate decision invalid.', $error->getMessage());
            }
        } finally {
            fclose($stream);
        }
    }
}
