<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Files;

use DevpuraShalin\Security\Contracts\FileScanner;
use DevpuraShalin\Security\Contracts\QuarantineStore;
use DevpuraShalin\Security\Contracts\RateLimiter;
use DevpuraShalin\Security\Contracts\UploadScanner;
use DevpuraShalin\Security\Data\FileInspection;
use DevpuraShalin\Security\Data\FileScanResult;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Services\OperationalReporter;
use DevpuraShalin\Security\Services\Redactor;
use Illuminate\Database\Connection;
use Illuminate\Database\DatabaseManager;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\Crypt;
use Symfony\Component\HttpFoundation\File\UploadedFile;

final class DatabaseQuarantineStore implements QuarantineStore
{
    private Connection $connection;

    private string $scope;

    public function __construct(DatabaseManager $database, private PrivateQuarantineDisk $disk, private UploadInspector $inspector, private FilenamePolicy $names, private Redactor $redactor, private OperationalReporter $reporter, private RateLimiter $limiter)
    {
        $application = config('security.application');
        $prefix = config('security.prefix');
        $name = config('security.quarantine.connection');
        if (! is_string($application) || $application === '' || strlen($application) > 256 || ! is_string($prefix) || $prefix === '' || strlen($prefix) > 128 || ($name !== null && ! is_string($name))) {
            throw new ControlUnavailable('quarantine_configuration');
        }
        $this->scope = hash('sha256', json_encode([$application, $prefix], JSON_THROW_ON_ERROR));
        try {
            $this->connection = $database->connection($name);
        } catch (\Throwable $error) {
            $this->reporter->error('quarantine.connection_unavailable', $error);
            throw new ControlUnavailable('quarantine_configuration');
        }
    }

    public function stage(#[\SensitiveParameter] UploadedFile $file, ?string $tenant, string $actor): array
    {
        return $this->guard(function () use ($file, $tenant, $actor): array {
            if (config('security.quarantine.enabled', false) !== true || ! extension_loaded('sodium') || ! $file->isValid() || is_link($file->getPathname())) {
                throw new \RuntimeException('Quarantine capture is disabled or its input is invalid.');
            }
            $tenantKey = $this->tenant($tenant);
            $actorKey = $this->actor($actor);
            $input = fopen($file->getPathname(), 'rb');
            if ($input === false) {
                throw new \RuntimeException('Quarantine input is unavailable.');
            }
            $key = sodium_crypto_secretstream_xchacha20poly1305_keygen();
            $ioLease = null;
            try {
                $ioLease = $this->acquireIO();
                $stat = fstat($input);
                if ($stat === false || ($stat['mode'] & 0170000) !== 0100000 || $stat['size'] < 0 || $stat['size'] > $this->limit('max_file_bytes', 10485760, 104857600) || ! flock($input, LOCK_SH | LOCK_NB)) {
                    throw new \RuntimeException('Quarantine input exceeds its bounded policy.');
                }
                $id = bin2hex(random_bytes(16));
                $owner = bin2hex(random_bytes(32));
                $bytes = $stat['size'];
                $storedBytes = $this->disk->storedSize($bytes);
                $name = $file->getClientOriginalName();
                $extension = strlen($name) <= 255 ? strtolower(pathinfo($name, PATHINFO_EXTENSION)) : '';
                $types = config('security.uploads.allowed');
                if (! is_array($types)) {
                    throw new \RuntimeException('Quarantine file policy is unavailable.');
                }
                $metadata = Crypt::encryptString(json_encode(['extension' => preg_match('/^[a-z0-9]{1,12}$/D', $extension) && array_key_exists($extension, $types) ? $extension : 'unknown', 'unsafe_name' => ! $this->names->safe($file->getClientOriginalPath())], JSON_THROW_ON_ERROR));
                $wrapped = Crypt::encryptString(base64_encode($key));
                $this->transaction(function () use ($id, $tenantKey, $actorKey, $owner, $bytes, $storedBytes, $metadata, $wrapped): void {
                    $capacity = $this->capacity();
                    $tenantCapacity = $this->capacity($this->tenantCapacityScope($tenantKey));
                    if ($capacity['records'] >= $this->limit('max_records', 1000, 10000) || $storedBytes > $this->limit('max_stored_bytes', 1073741824, 10737418240) - $capacity['bytes']) {
                        throw new \RuntimeException('Quarantine capacity exhausted.');
                    }
                    if ($tenantCapacity['records'] >= $this->limit('max_tenant_records', 100, 10000) || $storedBytes > $this->limit('max_tenant_bytes', 268435456, 10737418240) - $tenantCapacity['bytes']) {
                        throw new \RuntimeException('Tenant quarantine capacity exhausted.');
                    }
                    $now = $this->now();
                    $this->connection->table('security_quarantine_capacity')->where('scope', $this->scope)->update(['records' => $capacity['records'] + 1, 'bytes' => $capacity['bytes'] + $storedBytes]);
                    $this->connection->table('security_quarantine_capacity')->where('scope', $this->tenantCapacityScope($tenantKey))->update(['records' => $tenantCapacity['records'] + 1, 'bytes' => $tenantCapacity['bytes'] + $storedBytes]);
                    $this->connection->table('security_quarantine')->insert(['id' => $id, 'scope' => $this->scope, 'tenant_key' => $tenantKey, 'state' => 'pending', 'ready' => false, 'revision' => 0, 'bytes' => $bytes, 'stored_bytes' => $storedBytes, 'wrapped_key' => $wrapped, 'metadata' => $metadata, 'lease_owner' => hash('sha256', $owner), 'lease_until' => $now + 120, 'expires' => $now + 120, 'created_at' => now(), 'updated_at' => now()]);
                    $this->audit($id, $actorKey, 'staged', ['bytes' => $bytes]);
                });
                // Failed/crashed staging retains its quota and a non-ready record.
                // Expired cleanup needs the file's OS lock before freeing capacity.
                $stored = $this->disk->write($this->scope, $id, $input, $key, $this->associated($id, $tenantKey), $bytes, hrtime(true) / 1e9 + 10);
                $this->transaction(function () use ($id, $tenantKey, $actorKey, $owner, $stored): void {
                    $row = $this->owned($id, $tenantKey, $owner);
                    if ($row->state !== 'pending' || $row->ready || (int) $row->stored_bytes !== $stored['stored_bytes']) {
                        throw new \RuntimeException('Quarantine staging ownership changed.');
                    }
                    $this->connection->table('security_quarantine')->where('id', $id)->update(['ready' => true, 'revision' => 1, 'fingerprint' => $this->contentFingerprint($stored['digest']), 'lease_owner' => null, 'lease_until' => 0, 'expires' => $this->now() + $this->limit('retention_days', 30, 365) * 86400, 'updated_at' => now()]);
                    $this->audit($id, $actorKey, 'ready', []);
                });

                return $this->find($id, $tenant) ?? throw new \RuntimeException('Quarantine staging outcome is unavailable.');
            } finally {
                if ($ioLease !== null) {
                    $this->releaseIO($ioLease);
                }
                sodium_memzero($key);
                fclose($input);
            }
        });
    }

    public function inspect(string $id, ?string $tenant, string $actor): array
    {
        return $this->guard(fn () => $this->inspectKey($id, $this->tenant($tenant), $actor));
    }

    public function inspectPending(int $limit, string $actor, ?string $tenant = null, bool $allTenants = false): array
    {
        return $this->guard(function () use ($limit, $actor, $tenant, $allTenants): array {
            if ($limit < 1 || $limit > 25 || ($allTenants && $tenant !== null)) {
                throw new \InvalidArgumentException('Invalid bounded quarantine maintenance scope.');
            }
            $this->actor($actor);
            $now = $this->now();
            $rows = $this->connection->table('security_quarantine')->where('scope', $this->scope)->where('state', 'pending')->where('ready', true)->where('lease_until', '<=', $now)->where('expires', '>', $now);
            if (! $allTenants) {
                $rows->where('tenant_key', $this->tenant($tenant));
            }

            return $rows->orderBy('created_at')->orderBy('id')->limit($limit)->get()->map(fn ($row) => $this->inspectKey($row->id, $row->tenant_key, $actor))->all();
        });
    }

    private function inspectKey(string $id, string $tenantKey, string $actor): array
    {
        return $this->guard(function () use ($id, $tenantKey, $actor): array {
            $claim = $this->claim($id, $tenantKey, 'pending', $this->actor($actor));
            if ($claim === null) {
                return $this->findKey($id, $tenantKey) ?? throw new \RuntimeException('Quarantine record is unavailable.');
            }
            [$row, $owner] = $claim;
            $reader = null;
            $policy = $this->policy();
            try {
                $metadata = json_decode(Crypt::decryptString($row->metadata), true, 8, JSON_THROW_ON_ERROR);
                if (! is_array($metadata) || ! is_bool($metadata['unsafe_name'] ?? null) || ! is_string($metadata['extension'] ?? null) || ! preg_match('/^[a-z0-9]{1,12}$/D', $metadata['extension'])) {
                    throw new \RuntimeException('Invalid quarantine metadata.');
                }
                if ($metadata['unsafe_name']) {
                    $inspection = new FileInspection('rejected', (int) $row->bytes, 'application/octet-stream', null, new FileScanResult('unscanned', 'metadata.rejected'), [new Finding('upload.metadata', 'upload', 100, 1, 'files', true)]);
                } else {
                    $reader = $this->reader($row, $owner);
                    $file = new UploadedFile($reader->inspectionPath(), 'upload.'.$metadata['extension'], null, UPLOAD_ERR_OK, true);
                    $inspection = $this->inspector->inspect($file, hrtime(true) / 1e9 + 10);
                }
            } catch (\Throwable $error) {
                $this->reporter->error('quarantine.inspection_unavailable', $error);
                $inspection = new FileInspection('manual_review', (int) $row->bytes, 'unavailable', null, new FileScanResult('unavailable', 'quarantine.inspection_failed'), [new Finding('upload.inspection_unavailable', 'upload', 100, 1, 'files', true)]);
            }
            try {
                $this->transaction(function () use ($id, $row, $owner, $actor, $inspection, $policy): void {
                    $current = $this->owned($id, $row->tenant_key, $owner);
                    if ($current->state !== 'pending' || (int) $current->revision !== (int) $row->revision || $policy !== $this->policy()) {
                        throw new \RuntimeException('Quarantine inspection policy/ownership changed.');
                    }
                    if ($inspection->status === 'approved' && ($inspection->digest === null || ! hash_equals($current->fingerprint ?? '', $this->contentFingerprint($inspection->digest)))) {
                        throw new \RuntimeException('Inspection digest does not match the immutable object.');
                    }
                    $revision = (int) $current->revision + 1;
                    $receipt = Crypt::encryptString(json_encode(['id' => $id, 'scope' => $this->scope, 'tenant_key' => $row->tenant_key, 'revision' => $revision, 'status' => $inspection->status, 'fingerprint' => $current->fingerprint, 'policy' => $policy, 'checked_at' => $this->now(), 'mime' => $inspection->mime, 'scanner' => ['status' => $inspection->scanner->status, 'reason' => $inspection->scanner->reason], 'rules' => array_column($inspection->findings, 'rule')], JSON_THROW_ON_ERROR));
                    $this->connection->table('security_quarantine')->where('id', $id)->update(['state' => $inspection->status, 'revision' => $revision, 'receipt' => $receipt, 'lease_owner' => null, 'lease_until' => 0, 'updated_at' => now()]);
                    $this->audit($id, $this->actor($actor), 'inspected', ['status' => $inspection->status, 'scanner' => $inspection->scanner->status]);
                });
            } finally {
                $reader?->close();
            }

            return $this->findKey($id, $tenantKey) ?? throw new \RuntimeException('Quarantine inspection outcome is unavailable.');
        });
    }

    public function find(string $id, ?string $tenant): ?array
    {
        return $this->guard(function () use ($id, $tenant): ?array {
            return $this->findKey($id, $this->tenant($tenant));
        });
    }

    private function findKey(string $id, string $tenantKey): ?array
    {
        $row = $this->rows($tenantKey)->where('id', $this->id($id))->first();

        return $row === null ? null : $this->summary($row);
    }

    public function listing(?string $tenant, int $limit = 50, ?string $before = null, bool $allTenants = false): array
    {
        return $this->guard(function () use ($tenant, $limit, $before, $allTenants): array {
            if ($limit < 1 || $limit > 100 || ($allTenants && $tenant !== null)) {
                throw new \InvalidArgumentException('Invalid bounded quarantine page size.');
            }
            $rows = $this->connection->table('security_quarantine')->where('scope', $this->scope);
            if (! $allTenants) {
                $rows->where('tenant_key', $this->tenant($tenant));
            }
            if ($before !== null) {
                $cursor = (clone $rows)->where('id', $this->id($before))->first();
                if ($cursor === null) {
                    throw new \InvalidArgumentException('Quarantine cursor is unavailable in this scope.');
                }
                $rows->where(fn ($query) => $query->where('created_at', '<', $cursor->created_at)->orWhere(fn ($same) => $same->where('created_at', $cursor->created_at)->where('id', '<', $cursor->id)));
            }
            $now = $this->now();

            return $rows->orderByDesc('created_at')->orderByDesc('id')->limit($limit)->get()->map(fn ($row) => $this->summary($row, $now))->all();
        });
    }

    public function review(string $id, ?string $tenant, string $action, string $actor): array
    {
        return $this->guard(function () use ($id, $tenant, $action, $actor): array {
            if (! in_array($action, ['reject', 'rescan'], true)) {
                throw new \InvalidArgumentException('Unsupported quarantine review action.');
            }
            $this->transaction(function () use ($id, $tenant, $action, $actor): void {
                $row = $this->rows($this->tenant($tenant))->where('id', $this->id($id))->lockForUpdate()->first();
                if ($row === null || ! $row->ready || $row->state === 'deleting' || (int) $row->expires <= $this->now()) {
                    throw new \RuntimeException('Quarantine review target is unavailable.');
                }
                $this->connection->table('security_quarantine')->where('id', $id)->update(['state' => $action === 'reject' ? 'rejected' : 'pending', 'revision' => (int) $row->revision + 1, 'receipt' => null, 'lease_owner' => null, 'lease_until' => 0, 'updated_at' => now()]);
                $this->audit($id, $this->actor($actor), $action, []);
            });

            return $this->find($id, $tenant) ?? throw new \RuntimeException('Quarantine review outcome is unavailable.');
        });
    }

    public function openApproved(string $id, ?string $tenant, string $actor): QuarantineFile
    {
        return $this->guard(function () use ($id, $tenant, $actor): QuarantineFile {
            $actorKey = $this->actor($actor);
            $claim = $this->claim($id, $this->tenant($tenant), 'approved', $actorKey);
            if ($claim === null) {
                throw new \RuntimeException('Quarantine release is unavailable or busy.');
            }
            [$row, $owner] = $claim;
            try {
                $reader = $this->reader($row, $owner);
            } catch (\Throwable $error) {
                try {
                    $this->transaction(function () use ($row, $owner, $actorKey): void {
                        $current = $this->owned($row->id, $row->tenant_key, $owner);
                        $this->connection->table('security_quarantine')->where('id', $row->id)->update(['state' => 'manual_review', 'revision' => (int) $current->revision + 1, 'receipt' => null, 'lease_owner' => null, 'lease_until' => 0, 'updated_at' => now()]);
                        $this->audit($row->id, $actorKey, 'release_failed', []);
                    });
                } catch (\Throwable $stateError) {
                    $this->reporter->error('quarantine.release_state_unavailable', $stateError);
                }
                throw $error;
            }
            try {
                $this->transaction(function () use ($row, $owner, $actorKey): void {
                    $current = $this->owned($row->id, $row->tenant_key, $owner);
                    if ($current->state !== 'approved' || ! $this->releasable($current)) {
                        throw new \RuntimeException('The current quarantine policy requires reinspection.');
                    }
                    $this->connection->table('security_quarantine')->where('id', $row->id)->update(['releases' => min(1000000000, (int) $current->releases + 1), 'updated_at' => now()]);
                    $this->audit($row->id, $actorKey, 'released', ['bytes' => (int) $row->bytes]);
                });
            } catch (\Throwable $error) {
                $reader->close();
                throw $error;
            }

            return $reader;
        });
    }

    public function prune(int $limit = 100, ?string $tenant = null, bool $allTenants = false): int
    {
        return $this->guard(function () use ($limit, $tenant, $allTenants): int {
            if ($limit < 1 || $limit > 100 || ($allTenants && $tenant !== null)) {
                throw new \InvalidArgumentException('Invalid bounded quarantine prune size.');
            }
            $rows = $this->connection->table('security_quarantine')->where('scope', $this->scope)->where('expires', '<=', $this->now());
            if (! $allTenants) {
                $rows->where('tenant_key', $this->tenant($tenant));
            }
            $ids = $rows->orderBy('expires')->limit($limit)->pluck('id');
            $deleted = 0;
            foreach ($ids as $id) {
                $owner = bin2hex(random_bytes(32));
                $row = $this->transaction(function () use ($id, $owner): ?object {
                    $row = $this->connection->table('security_quarantine')->where('scope', $this->scope)->where('id', $id)->lockForUpdate()->first();
                    if ($row === null || (int) $row->expires > $this->now() || (int) $row->lease_until > $this->now()) {
                        return null;
                    }
                    $this->connection->table('security_quarantine')->where('id', $id)->update(['state' => 'deleting', 'revision' => (int) $row->revision + 1, 'receipt' => null, 'lease_owner' => hash('sha256', $owner), 'lease_until' => $this->now() + 120, 'updated_at' => now()]);
                    $this->audit($id, $this->actor('quarantine-retention'), 'deleting', []);

                    return $row;
                });
                if ($row === null || ! $this->disk->remove($this->scope, $id)) {
                    continue;
                }
                $deleted += $this->transaction(function () use ($id, $owner, $row): int {
                    $current = $this->owned($id, $row->tenant_key, $owner);
                    if ($current->state !== 'deleting') {
                        throw new \RuntimeException('Quarantine deletion ownership changed.');
                    }
                    $capacity = $this->capacity();
                    $tenantScope = $this->tenantCapacityScope($current->tenant_key);
                    $tenantCapacity = $this->capacity($tenantScope);
                    if ($capacity['records'] < 1 || $capacity['bytes'] < (int) $current->stored_bytes || $tenantCapacity['records'] < 1 || $tenantCapacity['bytes'] < (int) $current->stored_bytes) {
                        throw new \RuntimeException('Invalid quarantine accounting.');
                    }
                    $this->audit($id, $this->actor('quarantine-retention'), 'deleted', []);
                    $this->connection->table('security_quarantine')->where('id', $id)->delete();
                    $this->connection->table('security_quarantine_capacity')->where('scope', $this->scope)->update(['records' => $capacity['records'] - 1, 'bytes' => $capacity['bytes'] - (int) $current->stored_bytes]);
                    if ($tenantCapacity['records'] === 1) {
                        $this->connection->table('security_quarantine_capacity')->where('scope', $tenantScope)->delete();
                    } else {
                        $this->connection->table('security_quarantine_capacity')->where('scope', $tenantScope)->update(['records' => $tenantCapacity['records'] - 1, 'bytes' => $tenantCapacity['bytes'] - (int) $current->stored_bytes]);
                    }

                    return 1;
                });
            }

            return $deleted;
        });
    }

    private function claim(string $id, string $tenantKey, string $state, string $actor): ?array
    {
        return $this->transaction(function () use ($id, $tenantKey, $state, $actor): ?array {
            $row = $this->rows($tenantKey)->where('id', $this->id($id))->lockForUpdate()->first();
            $now = $this->now();
            if ($row === null || ! $row->ready || $row->state !== $state || (int) $row->expires <= $now || (int) $row->lease_until > $now) {
                return null;
            }
            if (($state === 'approved' && ! $this->releasable($row, null, $now)) || ! $this->disk->cleanWorking($this->scope, $id)) {
                return null;
            }
            $owner = bin2hex(random_bytes(32));
            $this->connection->table('security_quarantine')->where('id', $id)->update(['lease_owner' => hash('sha256', $owner), 'lease_until' => $now + 120]);
            $this->audit($id, $actor, 'claimed', ['purpose' => $state === 'approved' ? 'release' : 'inspection']);

            return [$row, $owner];
        });
    }

    private function reader(object $row, #[\SensitiveParameter] string $owner): QuarantineFile
    {
        $key = base64_decode(Crypt::decryptString($row->wrapped_key), true);
        if (! is_string($key) || strlen($key) !== 32) {
            throw new \RuntimeException('Quarantine data key is unavailable.');
        }
        try {
            $ioLease = $this->acquireIO();
            try {
                $plain = $this->disk->decrypt($this->scope, $row->id, $key, $this->associated($row->id, $row->tenant_key), (int) $row->bytes, hrtime(true) / 1e9 + 10);
            } finally {
                $this->releaseIO($ioLease);
            }
        } finally {
            sodium_memzero($key);
        }
        if (! hash_equals($row->fingerprint ?? '', $this->contentFingerprint($plain['digest']))) {
            $this->disk->closeWorking($this->scope, $row->id, $plain['stream']);
            throw new \RuntimeException('Quarantine content fingerprint changed.');
        }
        $closedFile = false;

        return new QuarantineFile($plain['stream'], $plain['path'], function () use ($row, $owner, $plain, &$closedFile): void {
            if (! $closedFile) {
                $this->disk->closeWorking($this->scope, $row->id, $plain['stream']);
                $closedFile = true;
            }
            $this->transaction(function () use ($row, $owner): void {
                $this->rows($row->tenant_key)->where('id', $row->id)->where('lease_owner', hash('sha256', $owner))->update(['lease_owner' => null, 'lease_until' => 0]);
            });
        }, $this->reporter);
    }

    private function owned(string $id, string $tenantKey, #[\SensitiveParameter] string $owner): object
    {
        $row = $this->rows($tenantKey)->where('id', $id)->lockForUpdate()->first();
        if ($row === null || ! is_string($row->lease_owner) || ! hash_equals($row->lease_owner, hash('sha256', $owner)) || (int) $row->lease_until <= $this->now()) {
            throw new \RuntimeException('Quarantine owner capability is no longer valid.');
        }

        return $row;
    }

    private function summary(object $row, ?int $now = null): array
    {
        $now ??= $this->now();
        $receipt = $this->receipt($row);

        return ['id' => $row->id, 'status' => $row->state, 'ready' => (bool) $row->ready, 'revision' => (int) $row->revision, 'bytes' => (int) $row->bytes, 'mime' => $receipt['mime'] ?? 'application/octet-stream', 'scanner' => $receipt['scanner']['status'] ?? 'unscanned', 'scanner_reason' => $receipt['scanner']['reason'] ?? 'scanner.not_configured', 'inspection_issues' => $receipt['rules'] ?? [], 'releasable' => $row->state === 'approved' && $this->releasable($row, $receipt, $now), 'processing' => $row->lease_owner !== null && (int) $row->lease_until > $now, 'expires' => (int) $row->expires, 'created_at' => $row->created_at, 'releases' => (int) $row->releases];
    }

    private function receipt(object $row): ?array
    {
        if ($row->receipt === null) {
            return null;
        }
        try {
            $receipt = json_decode(Crypt::decryptString($row->receipt), true, 16, JSON_THROW_ON_ERROR);
            if (! is_array($receipt) || ($receipt['id'] ?? null) !== $row->id || ($receipt['scope'] ?? null) !== $this->scope || ($receipt['tenant_key'] ?? null) !== $row->tenant_key || ($receipt['revision'] ?? null) !== (int) $row->revision || ($receipt['status'] ?? null) !== $row->state || ($receipt['fingerprint'] ?? null) !== $row->fingerprint || ! is_int($receipt['checked_at'] ?? null) || ! is_string($receipt['mime'] ?? null) || strlen($receipt['mime']) > 128 || ! is_array($receipt['scanner'] ?? null)) {
                throw new \RuntimeException('Invalid authenticated quarantine receipt.');
            }

            return $receipt;
        } catch (\Throwable $error) {
            $this->reporter->error('quarantine.receipt_invalid', $error);

            return null;
        }
    }

    private function releasable(object $row, ?array $receipt = null, ?int $now = null): bool
    {
        $receipt ??= $this->receipt($row);
        $now ??= $this->now();

        $requiresClean = config('security.uploads.scanner_required', false) || config('security.uploads.clamav.enabled', false) || app()->bound(FileScanner::class) || app()->bound(UploadScanner::class);

        return $receipt !== null && $row->state === 'approved' && $receipt['status'] === 'approved' && ($receipt['policy'] ?? null) === $this->policy() && $receipt['checked_at'] <= $now + 5 && $now < $receipt['checked_at'] + $this->limit('approval_seconds', 86400, 604800) && (int) $row->expires > $now && in_array($receipt['scanner']['status'] ?? null, ['clean', 'unscanned'], true) && (! $requiresClean || $receipt['scanner']['status'] === 'clean');
    }

    private function policy(): string
    {
        $uploads = config('security.uploads');
        if (! is_array($uploads)) {
            throw new \RuntimeException('Upload policy is unavailable.');
        }
        $fields = array_intersect_key($uploads, array_fill_keys(['max_bytes', 'image_pixels', 'allowed', 'archive_entries', 'archive_bytes', 'archive_entry_bytes', 'archive_ratio', 'scanner_required', 'pdf'], true));

        // Version 2 requires structural document inspection, including hosts
        // whose previously published configuration has no new PDF settings.
        return hash('sha256', json_encode([2, $this->limit('policy_version', 1, 1000000000), $fields, config('security.uploads.clamav.enabled', false)], JSON_THROW_ON_ERROR));
    }

    private function rows(string $tenantKey): Builder
    {
        return $this->connection->table('security_quarantine')->where('scope', $this->scope)->where('tenant_key', $tenantKey);
    }

    private function tenant(?string $tenant): string
    {
        if ($tenant !== null && ($tenant === '' || strlen($tenant) > 255 || preg_match('//u', $tenant) !== 1 || preg_match('/[\x00-\x1f\x7f]/', $tenant))) {
            throw new \InvalidArgumentException('Invalid trusted quarantine tenant.');
        }

        return $this->redactor->fingerprint(json_encode([$this->scope, $tenant], JSON_THROW_ON_ERROR));
    }

    private function actor(string $actor): string
    {
        if ($actor === '' || strlen($actor) > 256) {
            throw new \InvalidArgumentException('Invalid quarantine actor.');
        }

        return $this->redactor->fingerprint('quarantine-actor:'.$actor);
    }

    private function id(string $id): string
    {
        if (! preg_match('/^[a-f0-9]{32}$/D', $id)) {
            throw new \InvalidArgumentException('Invalid quarantine identifier.');
        }

        return $id;
    }

    private function associated(string $id, string $tenantKey): string
    {
        return json_encode([1, $this->scope, $tenantKey, $id], JSON_THROW_ON_ERROR);
    }

    private function contentFingerprint(string $digest): string
    {
        return $this->redactor->fingerprint('quarantine-content:'.$digest);
    }

    private function tenantCapacityScope(string $tenantKey): string
    {
        return hash('sha256', 'quarantine-tenant:'.$this->scope.':'.$tenantKey);
    }

    private function capacity(?string $scope = null): array
    {
        $scope ??= $this->scope;
        $row = $this->connection->table('security_quarantine_capacity')->where('scope', $scope)->lockForUpdate()->first();
        if ($row === null) {
            $this->connection->table('security_quarantine_capacity')->insertOrIgnore(['scope' => $scope, 'records' => 0, 'bytes' => 0]);
            $row = $this->connection->table('security_quarantine_capacity')->where('scope', $scope)->lockForUpdate()->first();
        }
        $records = filter_var($row?->records, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0, 'max_range' => 10000]]);
        $bytes = filter_var($row?->bytes, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0, 'max_range' => 10737418240]]);
        if ($records === false || $bytes === false) {
            throw new \RuntimeException('Invalid bounded quarantine capacity.');
        }

        return ['records' => $records, 'bytes' => $bytes];
    }

    private function audit(string $id, string $actor, string $action, array $details): void
    {
        $this->connection->table('security_audit_logs')->insert(['actor' => $actor, 'action' => 'quarantine.'.$action, 'details' => json_encode(['scope' => $this->scope, 'file' => $id] + $details, JSON_THROW_ON_ERROR), 'created_at' => now()]);
    }

    private function limit(string $key, int $default, int $maximum): int
    {
        $value = config('security.quarantine.'.$key, $default);
        if (! is_int($value) || $value < 1 || $value > $maximum) {
            throw new \InvalidArgumentException('Invalid bounded quarantine policy.');
        }

        return $value;
    }

    private function acquireIO(): array
    {
        $result = $this->limiter->consume('quarantine-io:'.$this->scope, [], $this->limit('io_concurrency', 2, 16), 35);
        if (! $result->allowed || $result->lease === null) {
            throw new \RuntimeException('Bounded quarantine I/O capacity is unavailable.');
        }

        return $result->lease;
    }

    private function releaseIO(array $lease): void
    {
        try {
            $this->limiter->release($lease);
        } catch (\Throwable $error) {
            $this->reporter->error('quarantine.io_release_unavailable', $error);
        }
    }

    private function now(): int
    {
        $query = match ($this->connection->getDriverName()) {
            'mysql', 'mariadb' => 'select unix_timestamp() as epoch',
            'pgsql' => 'select extract(epoch from clock_timestamp()) as epoch',
            'sqlite' => "select cast(strftime('%s','now') as integer) as epoch",
            default => throw new \RuntimeException('Unsupported quarantine database.'),
        };

        return (int) $this->connection->selectOne($query)->epoch;
    }

    /**
     * @template T
     *
     * @param  callable(): T  $operation
     * @return T
     */
    private function transaction(#[\SensitiveParameter] callable $operation): mixed
    {
        if ($this->connection->transactionLevel() !== 0) {
            throw new \LogicException('Quarantine requires an autonomous security connection.');
        }

        return $this->connection->transaction($operation, 5);
    }

    /**
     * @template T
     *
     * @param  callable(): T  $operation
     * @return T
     */
    private function guard(#[\SensitiveParameter] callable $operation): mixed
    {
        set_error_handler(static function (): never {
            throw new \RuntimeException('Quarantine operation emitted an I/O warning.');
        });
        try {
            return $operation();
        } catch (\Throwable $error) {
            $this->reporter->error('quarantine.operation_failed', $error);
            throw new ControlUnavailable('quarantine');
        } finally {
            restore_error_handler();
        }
    }
}
