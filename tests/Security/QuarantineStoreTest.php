<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\FileScanner;
use DevpuraShalin\Security\Contracts\QuarantineStore;
use DevpuraShalin\Security\Contracts\UploadScanner;
use DevpuraShalin\Security\Data\FileScanResult;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Files\QuarantineFile;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

final class QuarantineStoreTest extends TestCase
{
    private string $root;

    private array $readers = [];

    protected function setUp(): void
    {
        parent::setUp();
        $this->root = realpath(sys_get_temp_dir()).'/shield-owned-quarantine-store-'.bin2hex(random_bytes(8));
        config(['security.quarantine.enabled' => true, 'security.quarantine.path' => $this->root, 'security.uploads.allowed' => ['txt' => ['text/plain']]]);
    }

    protected function tearDown(): void
    {
        try {
            foreach ($this->readers as $reader) {
                $reader->close();
            }
            if (isset($this->root) && is_dir($this->root)) {
                self::assertTrue(app('files')->deleteDirectory($this->root));
            }
        } finally {
            parent::tearDown();
        }
    }

    private function upload(string $bytes = 'Controlled private file.', string $name = 'private-customer-name.txt'): UploadedFile
    {
        return UploadedFile::fake()->createWithContent($name, $bytes);
    }

    private function reader(QuarantineStore $store, string $id, ?string $tenant): QuarantineFile
    {
        $reader = $store->openApproved($id, $tenant, 'authorized-operator');
        $this->readers[] = $reader;

        return $reader;
    }

    public function test_unreadable_metadata_and_wrapped_keys_require_review_without_releasing_bytes(): void
    {
        $store = app(QuarantineStore::class);
        foreach (['metadata', 'wrapped_key'] as $field) {
            $record = $store->stage($this->upload(), 'tenant', 'operator');
            DB::table('security_quarantine')->where('id', $record['id'])->update([$field => 'corrupted-controlled-fixture']);
            $result = $store->inspect($record['id'], 'tenant', 'worker');
            self::assertSame('manual_review', $result['status']);
            self::assertFalse($result['releasable']);
            self::assertSame('unavailable', $result['scanner']);
            self::assertFalse($result['processing']);
            self::assertSame([], glob($this->root.'/*/*.working'));
        }
    }

    public function test_invalid_scope_limits_and_review_actions_cannot_mutate_a_record(): void
    {
        $store = app(QuarantineStore::class);
        $record = $store->stage($this->upload(), 'tenant', 'operator');
        $operations = [
            fn () => $store->listing('tenant', 101),
            fn () => $store->listing('tenant', 25, str_repeat('f', 32)),
            fn () => $store->listing('tenant', 25, null, true),
            fn () => $store->inspectPending(26, 'operator'),
            fn () => $store->prune(0),
            fn () => $store->find('../foreign-path', 'tenant'),
            fn () => $store->find($record['id'], ''),
            fn () => $store->review($record['id'], 'tenant', 'approve', 'operator'),
            fn () => $store->inspect($record['id'], 'tenant', ''),
        ];
        foreach ($operations as $operation) {
            try {
                $operation();
                self::fail('An invalid administrative operation succeeded.');
            } catch (ControlUnavailable) {
                self::assertSame('pending', $store->find($record['id'], 'tenant')['status']);
                self::assertSame(1, $store->find($record['id'], 'tenant')['revision']);
            }
        }
        config(['security.quarantine.max_records' => 0]);
        try {
            $store->stage($this->upload(), 'tenant', 'operator');
            self::fail('Invalid configured capacity was accepted.');
        } catch (ControlUnavailable) {
            self::assertSame(1, DB::table('security_quarantine')->count());
        }
    }

    public function test_real_pending_inspection_approval_private_release_and_auditing(): void
    {
        $store = app(QuarantineStore::class);
        $pending = $store->stage($this->upload(), 'tenant-one', 'uploading-user');
        self::assertSame('pending', $pending['status']);
        self::assertTrue($pending['ready']);
        self::assertFalse($pending['releasable']);
        $approved = $store->inspect($pending['id'], 'tenant-one', 'scan-worker');
        self::assertSame('approved', $approved['status']);
        self::assertSame('unscanned', $approved['scanner']);
        self::assertTrue($approved['releasable']);
        $reader = $this->reader($store, $pending['id'], 'tenant-one');
        self::assertSame('Controlled private file.', stream_get_contents($reader->stream()));
        try {
            $store->openApproved($pending['id'], 'tenant-one', 'second-operator');
            self::fail('A simultaneous release obtained another plaintext copy.');
        } catch (ControlUnavailable) {
            self::assertTrue(is_resource($reader->stream()));
        }
        $reader->close();
        $result = $store->find($pending['id'], 'tenant-one');
        self::assertSame(1, $result['releases']);
        self::assertFalse($result['processing']);
        $row = DB::table('security_quarantine')->first();
        $persisted = json_encode([$row, DB::table('security_audit_logs')->get()], JSON_THROW_ON_ERROR);
        foreach (['Controlled private file.', 'private-customer-name', 'uploading-user', 'tenant-one'] as $private) {
            self::assertStringNotContainsString($private, $persisted);
        }
        self::assertStringNotContainsString('Controlled private file.', file_get_contents($this->root.'/'.$row->scope.'/'.$row->id.'.qsf'));
        self::assertSame([], glob($this->root.'/'.$row->scope.'/*.working'));
        self::assertSame(1, DB::table('security_audit_logs')->where('action', 'quarantine.released')->count());
    }

    public function test_trusted_tenant_and_application_scopes_isolate_find_list_and_release(): void
    {
        $store = app(QuarantineStore::class);
        $file = $store->stage($this->upload(), 'tenant-one', 'operator');
        $store->inspect($file['id'], 'tenant-one', 'worker');
        self::assertNull($store->find($file['id'], 'tenant-two'));
        self::assertSame([], $store->listing('tenant-two'));
        try {
            $store->openApproved($file['id'], 'tenant-two', 'operator');
            self::fail('A foreign tenant obtained a quarantine file.');
        } catch (ControlUnavailable) {
            self::assertCount(1, $store->listing('tenant-one'));
        }
        config(['security.application' => 'another-application']);
        $other = app(QuarantineStore::class);
        self::assertNull($other->find($file['id'], 'tenant-one'));
        self::assertSame([], $other->listing('tenant-one'));
    }

    public function test_global_and_tenant_capacity_are_atomic_and_separate(): void
    {
        config(['security.quarantine.max_records' => 2, 'security.quarantine.max_tenant_records' => 1]);
        $store = app(QuarantineStore::class);
        $one = $store->stage($this->upload(), 'tenant-one', 'operator');
        try {
            $store->stage($this->upload(), 'tenant-one', 'operator');
            self::fail('Tenant capacity was exceeded.');
        } catch (ControlUnavailable) {
            self::assertSame(1, DB::table('security_quarantine')->count());
        }
        $store->stage($this->upload(), 'tenant-two', 'operator');
        try {
            $store->stage($this->upload(), 'tenant-three', 'operator');
            self::fail('Global capacity was exceeded.');
        } catch (ControlUnavailable) {
            self::assertSame(2, DB::table('security_quarantine')->count());
            // One global row plus the two nonempty tenant quota rows; a failed
            // third tenant cannot leave an unbounded empty capacity registry.
            self::assertSame(3, DB::table('security_quarantine_capacity')->count());
        }
        $row = DB::table('security_quarantine')->where('id', $one['id'])->first();
        self::assertSame(2, (int) DB::table('security_quarantine_capacity')->where('scope', $row->scope)->value('records'));
    }

    public function test_capture_byte_limit_does_not_leave_partial_records_or_objects(): void
    {
        config(['security.quarantine.max_stored_bytes' => 1]);
        $store = app(QuarantineStore::class);
        try {
            $store->stage($this->upload(), null, 'operator');
            self::fail('The encrypted-byte quota was exceeded.');
        } catch (ControlUnavailable) {
            self::assertSame(0, DB::table('security_quarantine')->count());
            self::assertSame(0, DB::table('security_quarantine_capacity')->count());
            self::assertSame([], glob($this->root.'/*/*.qsf'));
        }
    }

    public function test_failed_initial_audit_rolls_back_admission_before_any_file_is_written(): void
    {
        $store = app(QuarantineStore::class);
        Schema::rename('security_audit_logs', 'security_quarantine_saved_audit');
        try {
            try {
                $store->stage($this->upload(), null, 'operator');
                self::fail('A capture survived failed audit persistence.');
            } catch (ControlUnavailable) {
                self::assertSame(0, DB::table('security_quarantine')->count());
                self::assertSame(0, DB::table('security_quarantine_capacity')->count());
                self::assertSame([], glob($this->root.'/*/*.qsf'));
            }
        } finally {
            Schema::rename('security_quarantine_saved_audit', 'security_audit_logs');
        }
    }

    public function test_reject_and_rescan_are_real_audited_transitions_without_a_manual_malware_override(): void
    {
        $store = app(QuarantineStore::class);
        $file = $store->stage($this->upload(), null, 'operator');
        $approved = $store->inspect($file['id'], null, 'worker');
        $rejected = $store->review($file['id'], null, 'reject', 'reviewer');
        self::assertSame('rejected', $rejected['status']);
        self::assertFalse($rejected['releasable']);
        self::assertGreaterThan($approved['revision'], $rejected['revision']);
        try {
            $store->review($file['id'], null, 'approve', 'reviewer');
            self::fail('An unsupported approval override was accepted.');
        } catch (ControlUnavailable) {
            self::assertSame('rejected', $store->find($file['id'], null)['status']);
        }
        self::assertSame('pending', $store->review($file['id'], null, 'rescan', 'reviewer')['status']);
        self::assertSame('approved', $store->inspect($file['id'], null, 'worker')['status']);
        self::assertSame(1, DB::table('security_audit_logs')->where('action', 'quarantine.reject')->count());
        self::assertSame(1, DB::table('security_audit_logs')->where('action', 'quarantine.rescan')->count());
    }

    public function test_scanner_failure_requires_manual_review_and_never_releases(): void
    {
        $this->app->bind(FileScanner::class, fn () => new class implements FileScanner
        {
            public function scan(mixed $stream, int $maximumBytes, float $timeout): FileScanResult
            {
                return new FileScanResult('unavailable', 'scanner.timeout');
            }
        });
        $store = app(QuarantineStore::class);
        $file = $store->stage($this->upload(), null, 'operator');
        $result = $store->inspect($file['id'], null, 'worker');
        self::assertSame('manual_review', $result['status']);
        self::assertSame('unavailable', $result['scanner']);
        self::assertFalse($result['releasable']);
        $this->expectException(ControlUnavailable::class);
        $store->openApproved($file['id'], null, 'operator');
    }

    public function test_plain_state_tampering_cannot_turn_a_rejected_object_into_an_approved_release(): void
    {
        $store = app(QuarantineStore::class);
        $file = $store->stage($this->upload('controlled rejected fixture', 'image.php'), null, 'operator');
        self::assertSame('rejected', $store->inspect($file['id'], null, 'worker')['status']);
        DB::table('security_quarantine')->where('id', $file['id'])->update(['state' => 'approved']);
        self::assertFalse($store->find($file['id'], null)['releasable']);
        $this->expectException(ControlUnavailable::class);
        $store->openApproved($file['id'], null, 'operator');
    }

    public function test_stronger_scan_policy_invalidates_old_unscanned_approval(): void
    {
        $store = app(QuarantineStore::class);
        $file = $store->stage($this->upload(), null, 'operator');
        self::assertTrue($store->inspect($file['id'], null, 'worker')['releasable']);
        config(['security.uploads.scanner_required' => true]);
        self::assertFalse($store->find($file['id'], null)['releasable']);
        $store->review($file['id'], null, 'rescan', 'operator');
        self::assertSame('manual_review', $store->inspect($file['id'], null, 'worker')['status']);
    }

    public function test_enabling_legacy_scanner_invalidates_unscanned_approval_until_a_real_rescan(): void
    {
        $store = app(QuarantineStore::class);
        $record = $store->stage($this->upload(), null, 'operator');
        self::assertTrue($store->inspect($record['id'], null, 'worker')['releasable']);
        $this->app->bind(UploadScanner::class, fn () => new class implements UploadScanner
        {
            public function scan(\Symfony\Component\HttpFoundation\File\UploadedFile $file): ?string
            {
                return null;
            }
        });
        self::assertFalse($store->find($record['id'], null)['releasable']);
        try {
            $store->openApproved($record['id'], null, 'operator');
            self::fail('An earlier unscanned receipt bypassed the newly enabled legacy scanner.');
        } catch (ControlUnavailable) {
            self::assertSame(0, DB::table('security_audit_logs')->where('action', 'quarantine.released')->count());
        }
        $store->review($record['id'], null, 'rescan', 'operator');
        $result = $store->inspect($record['id'], null, 'worker');
        self::assertSame('clean', $result['scanner']);
        self::assertTrue($result['releasable']);
        $reader = $this->reader($store, $record['id'], null);
        self::assertSame('Controlled private file.', stream_get_contents($reader->stream()));
    }

    public function test_document_policy_upgrade_invalidates_old_receipts_with_legacy_published_configuration(): void
    {
        $uploads = config('security.uploads');
        unset($uploads['pdf']);
        config(['security.uploads' => $uploads]);
        $store = app(QuarantineStore::class);
        $record = $store->stage($this->upload(), null, 'operator');
        self::assertTrue($store->inspect($record['id'], null, 'worker')['releasable']);
        $row = DB::table('security_quarantine')->where('id', $record['id'])->first();
        $receipt = json_decode(Crypt::decryptString($row->receipt), true, 16, JSON_THROW_ON_ERROR);
        // Reproduce the signed policy-v1 envelope emitted by the previously
        // verified implementation, without assuming new config was published.
        $fields = array_intersect_key($uploads, array_fill_keys(['max_bytes', 'image_pixels', 'allowed', 'archive_entries', 'archive_bytes', 'archive_entry_bytes', 'archive_ratio', 'scanner_required'], true));
        $receipt['policy'] = hash('sha256', json_encode([1, 1, $fields, false], JSON_THROW_ON_ERROR));
        DB::table('security_quarantine')->where('id', $record['id'])->update(['receipt' => Crypt::encryptString(json_encode($receipt, JSON_THROW_ON_ERROR))]);
        self::assertFalse($store->find($record['id'], null)['releasable']);
        $store->review($record['id'], null, 'rescan', 'operator');
        self::assertTrue($store->inspect($record['id'], null, 'worker')['releasable']);
    }

    public function test_pruning_waits_for_active_private_reader_then_frees_both_quotas_once(): void
    {
        $store = app(QuarantineStore::class);
        $file = $store->stage($this->upload(), 'tenant-one', 'operator');
        $store->inspect($file['id'], 'tenant-one', 'worker');
        $reader = $this->reader($store, $file['id'], 'tenant-one');
        DB::table('security_quarantine')->where('id', $file['id'])->update(['expires' => 0, 'lease_until' => 0]);
        self::assertSame(0, $store->prune(100, 'tenant-one'));
        self::assertSame(1, DB::table('security_quarantine')->count());
        self::assertSame('Controlled private file.', stream_get_contents($reader->stream()));
        $reader->close();
        DB::table('security_quarantine')->where('id', $file['id'])->update(['lease_until' => 0]);
        self::assertSame(1, $store->prune(100, 'tenant-one'));
        self::assertSame(0, $store->prune(100, 'tenant-one'));
        self::assertSame(0, DB::table('security_quarantine')->count());
        self::assertSame(1, DB::table('security_quarantine_capacity')->count());
        self::assertSame(0, (int) DB::table('security_quarantine_capacity')->value('records'));
        self::assertSame(0, (int) DB::table('security_quarantine_capacity')->value('bytes'));
        self::assertSame([], glob($this->root.'/*/*.qsf'));
        self::assertSame([], glob($this->root.'/*/*.working'));
        self::assertSame(1, DB::table('security_audit_logs')->where('action', 'quarantine.deleted')->count());
    }

    public function test_corrupted_approved_ciphertext_moves_to_manual_review_without_releasing_bytes(): void
    {
        $store = app(QuarantineStore::class);
        $file = $store->stage($this->upload(), null, 'operator');
        $store->inspect($file['id'], null, 'worker');
        $row = DB::table('security_quarantine')->where('id', $file['id'])->first();
        $path = $this->root.'/'.$row->scope.'/'.$row->id.'.qsf';
        $ciphertext = file_get_contents($path);
        $ciphertext[strlen($ciphertext) - 1] = chr(ord($ciphertext[strlen($ciphertext) - 1]) ^ 1);
        file_put_contents($path, $ciphertext);
        try {
            $store->openApproved($file['id'], null, 'operator');
            self::fail('Corrupted ciphertext was released.');
        } catch (ControlUnavailable) {
            self::assertSame('manual_review', $store->find($file['id'], null)['status']);
            self::assertFalse($store->find($file['id'], null)['releasable']);
            self::assertSame(0, DB::table('security_audit_logs')->where('action', 'quarantine.released')->count());
            self::assertSame(1, DB::table('security_audit_logs')->where('action', 'quarantine.release_failed')->count());
            self::assertSame([], glob($this->root.'/*/*.working'));
        }
    }

    public function test_release_audit_failure_rolls_back_the_outcome_and_cleans_the_private_copy(): void
    {
        $store = app(QuarantineStore::class);
        $file = $store->stage($this->upload(), null, 'operator');
        $store->inspect($file['id'], null, 'worker');
        $fail = true;
        DB::listen(static function ($query) use (&$fail): void {
            if ($fail && in_array('quarantine.released', $query->bindings, true)) {
                $fail = false;
                throw new \RuntimeException('Controlled release audit persistence failure.');
            }
        });
        try {
            $store->openApproved($file['id'], null, 'operator');
            self::fail('A release without a committed audit succeeded.');
        } catch (ControlUnavailable) {
            self::assertFalse($fail);
            self::assertSame(0, $store->find($file['id'], null)['releases']);
            self::assertFalse($store->find($file['id'], null)['processing']);
            self::assertSame([], glob($this->root.'/*/*.working'));
        }
        $reader = $this->reader($store, $file['id'], null);
        self::assertSame('Controlled private file.', stream_get_contents($reader->stream()));
        $reader->close();
    }

    public function test_fifo_pending_batches_and_cursor_pages_preserve_explicit_tenant_scope(): void
    {
        $store = app(QuarantineStore::class);
        $older = $store->stage($this->upload('controlled older'), 'tenant-one', 'operator');
        $newer = $store->stage($this->upload('controlled newer'), 'tenant-one', 'operator');
        $foreign = $store->stage($this->upload('controlled foreign'), 'tenant-two', 'operator');
        $store->inspect($newer['id'], 'tenant-one', 'worker');
        $processed = $store->inspectPending(1, 'worker', 'tenant-one');
        self::assertSame([$older['id']], array_column($processed, 'id'));
        self::assertSame('pending', $store->find($foreign['id'], 'tenant-two')['status']);
        self::assertSame([$foreign['id']], array_column($store->inspectPending(25, 'global-worker', null, true), 'id'));
        self::assertSame([], $store->inspectPending(25, 'global-worker', null, true));
        $all = $store->listing('tenant-one', 100);
        $first = $store->listing('tenant-one', 1);
        $second = $store->listing('tenant-one', 1, $first[0]['id']);
        self::assertSame(array_column($all, 'id'), [$first[0]['id'], $second[0]['id']]);
        self::assertCount(3, $store->listing(null, 100, null, true));
        $this->expectException(ControlUnavailable::class);
        $store->listing('tenant-one', 1, $foreign['id']);
    }

    public function test_private_readers_cannot_be_serialized_or_accidentally_returned_as_json(): void
    {
        $store = app(QuarantineStore::class);
        $file = $store->stage($this->upload(), null, 'operator');
        $store->inspect($file['id'], null, 'worker');
        $reader = $this->reader($store, $file['id'], null);
        foreach (['json', 'native'] as $format) {
            try {
                $format === 'json' ? json_encode($reader, JSON_THROW_ON_ERROR) : serialize($reader);
                self::fail('An ephemeral private reader was serialized.');
            } catch (\LogicException) {
                self::assertTrue(is_resource($reader->stream()));
            }
        }
        $reader->close();
    }

    public function test_disabled_capture_and_enclosing_host_transactions_cannot_publish_files(): void
    {
        $store = app(QuarantineStore::class);
        config(['security.quarantine.enabled' => false]);
        try {
            $store->stage($this->upload(), null, 'operator');
            self::fail('Implicitly enabled quarantine capture succeeded.');
        } catch (ControlUnavailable) {
            self::assertSame(0, DB::table('security_quarantine')->count());
        }
        config(['security.quarantine.enabled' => true]);
        DB::beginTransaction();
        try {
            try {
                $store->stage($this->upload(), null, 'operator');
                self::fail('A file was published under a host transaction.');
            } catch (ControlUnavailable) {
                self::assertSame(0, DB::table('security_quarantine')->count());
            }
        } finally {
            DB::rollBack();
        }
        self::assertSame([], glob($this->root.'/*/*.qsf'));
    }
}
