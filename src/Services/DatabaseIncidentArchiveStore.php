<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\IncidentArchiveStore;
use DevpuraShalin\Security\Data\IncidentArchiveFile;
use DevpuraShalin\Security\Files\PrivateQuarantineDisk;
use DevpuraShalin\Security\Files\QuarantineFile;
use Illuminate\Database\Connection;

/** Default durable local sink. Publication and deletion never assume a successful SQL acknowledgement. */
final class DatabaseIncidentArchiveStore implements IncidentArchiveStore
{
    public function put(#[\SensitiveParameter] mixed $stream, int $bytes, string $digest, array $manifest, ?string $tenant, #[\SensitiveParameter] string $actor, ?float $deadline = null): array
    {
        [$db,$policy] = $this->context();
        $this->identity($tenant, $actor);
        $deadline = $this->deadline($deadline);
        if (! is_resource($stream) || ! stream_get_meta_data($stream)['seekable'] || $bytes < 1 || $bytes > 33554432 || ! preg_match('/^[a-f0-9]{64}$/D', $digest)) {
            throw new \InvalidArgumentException('Invalid archive input.');
        }
        $manifest = IncidentArchiveManifest::validate($manifest, $tenant);
        $json = json_encode($manifest, JSON_THROW_ON_ERROR);
        $scope = IncidentScope::application();
        $batch = $db->table('security_incident_retention_batches')->useWritePdo()->where('scope', $scope)->where('id', $manifest['batch_id'])->where('tenant', $tenant)->first();
        if ($batch === null || ! in_array($batch->state, ['captured', 'stored', 'committed'], true) || $batch->manifest !== $json || $batch->digest !== $digest || IncidentArchiveManifest::integer($batch->bytes) !== $bytes) {
            throw new \RuntimeException('Archive does not match its captured retention batch.');
        }
        $existing = $db->table('security_incident_archives')->useWritePdo()->where('scope', $scope)->where('batch_id', $batch->id)->first();
        if ($existing !== null) {
            if ($existing->tenant !== $tenant || $existing->manifest !== $json || $existing->digest !== $digest || IncidentArchiveManifest::integer($existing->bytes) !== $bytes) {
                throw new \RuntimeException('Archive batch identity changed.');
            }
            if ($existing->state === 'ready') {
                return $this->summary($existing);
            }
            if ($batch->state === 'committed' || ($existing->state === 'writing' && $existing->lease_until > IncidentDatabase::now($db)->format('Y-m-d H:i:s')) || ! $this->erase($db, $existing->id, $tenant, $actor, $policy)) {
                throw new \RuntimeException('Previous archive publication is busy or requires recovery.');
            }
        }
        $disk = $this->disk($policy);
        $id = bin2hex(random_bytes(16));
        $storedBytes = $disk->storedSize($bytes);
        $now = IncidentDatabase::now($db);
        $row = $db->transaction(function () use ($db, $policy, $scope, $id, $tenant, $actor, $manifest, $json, $digest, $bytes, $storedBytes, $disk, $now) {
            $db->table('security_incident_archive_capacity')->insertOrIgnore(['scope' => $scope, 'records' => 0, 'bytes' => 0]);
            $capacity = $db->table('security_incident_archive_capacity')->where('scope', $scope)->lockForUpdate()->first();
            if ($capacity === null || (int) $capacity->records >= $policy['max_records'] || (int) $capacity->bytes > $policy['max_bytes'] - $storedBytes || $db->table('security_incident_archives')->where('scope', $scope)->where('tenant', $tenant)->count() >= $policy['max_tenant_records']) {
                throw new \RuntimeException('Private archive capacity exhausted.');
            }
            $row = ['id' => $id, 'scope' => $scope, 'tenant' => $tenant, 'actor' => $actor, 'batch_id' => $manifest['batch_id'], 'state' => 'writing', 'bytes' => $bytes, 'stored_bytes' => $storedBytes, 'storage_key' => $disk->storageIdentity(), 'manifest' => $json, 'digest' => $digest, 'lease_until' => $now->modify('+120 seconds')->format('Y-m-d H:i:s'), 'created_at' => $now->format('Y-m-d H:i:s')];
            $db->table('security_incident_archives')->insert($row);
            $db->table('security_incident_archive_capacity')->where('scope', $scope)->update(['records' => (int) $capacity->records + 1, 'bytes' => (int) $capacity->bytes + $storedBytes]);
            $this->audit($db, $actor, 'reserved', $id, $tenant, ['bytes' => $bytes]);

            return (object) $row;
        }, 5);
        $key = null;
        try {
            if (! rewind($stream)) {
                throw new \RuntimeException('Cannot rewind archive input.');
            }
            $key = random_bytes(32);
            $stored = $disk->write($scope, $id, $stream, $key, $this->associated($row), $bytes, $deadline);
            if (! hash_equals($digest, $stored['digest']) || $stored['stored_bytes'] !== $storedBytes) {
                throw new \RuntimeException('Archive input changed during publication.');
            }
            $disk->syncDirectory($scope);
            $wrapped = app(ArtifactKeyWrapper::class)->wrap($key);
            $receipt = $this->receipt($row, $key);
            $db->transaction(function () use ($db, $row, $wrapped, $receipt, $actor, $tenant) {
                $changed = $db->table('security_incident_archives')->where('scope', $row->scope)->where('id', $row->id)->where('state', 'writing')->where('lease_until', '>', IncidentDatabase::now($db)->format('Y-m-d H:i:s'))->update(['state' => 'ready', 'wrapped_key' => $wrapped, 'receipt' => $receipt, 'lease_until' => null]);
                if ($changed !== 1) {
                    throw new \RuntimeException('Archive publication lease expired.');
                }
                $this->audit($db, $actor, 'published', $row->id, $tenant, ['bytes' => (int) $row->bytes, 'digest' => $row->digest]);
            }, 5);
            $row->state = 'ready';

            return $this->summary($row);
        } catch (\Throwable $error) {
            // A commit may have succeeded even if its acknowledgement was lost.
            // Never remove a published archive during failure cleanup.
            try {
                $db->transaction(function () use ($db, $scope, $id, $disk) {
                    $current = $db->table('security_incident_archives')->where('scope', $scope)->where('id', $id)->lockForUpdate()->first();
                    if ($current !== null && $current->state === 'writing' && $current->receipt === null) {
                        if ($disk->remove($scope, $id)) {
                            $disk->syncDirectory($scope);
                        }
                        $db->table('security_incident_archives')->where('scope', $scope)->where('id', $id)->where('state', 'writing')->update(['state' => 'failed', 'lease_until' => null]);
                    }
                });
            } catch (\Throwable $cleanup) {
                app(OperationalReporter::class)->error('archive.cleanup_unavailable', $cleanup);
            }
            throw $error;
        } finally {
            if (is_string($key)) {
                sodium_memzero($key);
            }
        }
    }

    public function find(string $id, ?string $tenant): ?array
    {
        [$db] = $this->context();
        $this->id($id);
        $this->identity($tenant);
        $row = $db->table('security_incident_archives')->useWritePdo()->where('scope', IncidentScope::application())->where('tenant', $tenant)->where('id', $id)->first();

        return $row === null ? null : $this->summary($row);
    }

    public function listing(?string $tenant, int $limit = 25, ?string $before = null): array
    {
        [$db] = $this->context();
        $this->identity($tenant);
        if ($limit < 1 || $limit > 100) {
            throw new \InvalidArgumentException('Invalid archive listing budget.');
        }
        $query = $db->table('security_incident_archives')->useWritePdo()->where('scope', IncidentScope::application())->where('tenant', $tenant);
        if ($before !== null) {
            $this->id($before);
            $cursor = (clone $query)->where('id', $before)->first();
            if ($cursor === null) {
                throw new \InvalidArgumentException('Archive cursor is unavailable in this scope.');
            }
            $query->where(fn ($next) => $next->where('created_at', '<', $cursor->created_at)->orWhere(fn ($tie) => $tie->where('created_at', $cursor->created_at)->where('id', '<', $before)));
        }
        $items = $query->orderByDesc('created_at')->orderByDesc('id')->limit($limit)->get()->map(fn ($row) => $this->summary($row))->all();

        return ['items' => $items, 'next' => count($items) === $limit ? $items[array_key_last($items)]['id'] : null];
    }

    public function open(string $id, ?string $tenant, #[\SensitiveParameter] string $actor, ?float $deadline = null): IncidentArchiveFile
    {
        [$db,$policy] = $this->context();
        $this->id($id);
        $this->identity($tenant, $actor);
        $row = $db->table('security_incident_archives')->useWritePdo()->where('scope', IncidentScope::application())->where('tenant', $tenant)->where('id', $id)->first();
        if ($row === null || $row->state !== 'ready') {
            throw new \RuntimeException('Private archive unavailable.');
        }
        $disk = $this->disk($policy);
        if (! hash_equals($disk->storageIdentity(), $row->storage_key)) {
            throw new \RuntimeException('Archive storage binding changed.');
        }
        $key = app(ArtifactKeyWrapper::class)->unwrap($row->wrapped_key);
        $opened = null;
        try {
            if (! hash_equals($this->receipt($row, $key), $row->receipt)) {
                throw new \RuntimeException('Archive receipt changed.');
            }
            $metadata = $this->summary($row);
            $opened = $disk->decrypt($row->scope, $id, $key, $this->associated($row), IncidentArchiveManifest::integer($row->bytes), $this->deadline($deadline), true);
            if (! hash_equals($row->digest, $opened['digest'])) {
                throw new \RuntimeException('Archive content changed.');
            }
            $this->audit($db, $actor, 'opened', $id, $tenant, ['digest' => $row->digest]);
            $stream = $opened['stream'];
            $file = new QuarantineFile($stream, $opened['path'], static fn () => $disk->closeAnonymous($opened), app(OperationalReporter::class));

            return new IncidentArchiveFile($file, $metadata);
        } catch (\Throwable $error) {
            if (is_array($opened)) {
                $disk->closeAnonymous($opened);
            }
            throw $error;
        } finally {
            sodium_memzero($key);
        }
    }

    public function remove(string $id, ?string $tenant, #[\SensitiveParameter] string $actor): bool
    {
        [$db,$policy] = $this->context();
        $this->id($id);
        $this->identity($tenant, $actor);

        return $this->erase($db, $id, $tenant, $actor, $policy);
    }

    public function prune(int $limit = 25): int
    {
        [$db,$policy] = $this->context();
        if ($limit < 1 || $limit > 100) {
            throw new \InvalidArgumentException('Invalid archive pruning budget.');
        }
        $scope = IncidentScope::application();
        $now = IncidentDatabase::now($db);
        $cutoff = $now->modify('-'.$policy['days'].' days')->format('Y-m-d H:i:s');
        $candidates = $db->table('security_incident_archives as a')->useWritePdo()->leftJoin('security_incident_retention_batches as b', function ($join) {
            $join->on('a.batch_id', '=', 'b.id')->on('a.scope', '=', 'b.scope');
        })->where('a.scope', $scope)->where(function ($eligible) use ($cutoff, $now) {
            $eligible->where('a.state', 'deleting')->orWhere(fn ($failed) => $failed->whereIn('a.state', ['writing', 'failed'])->whereNull('a.receipt')->where(fn ($lease) => $lease->whereNull('a.lease_until')->orWhere('a.lease_until', '<=', $now->format('Y-m-d H:i:s')))->where(fn ($batch) => $batch->whereNull('b.state')->orWhere('b.state', '!=', 'committed')))
                ->orWhere(fn ($ready) => $ready->where('a.state', 'ready')->where(fn ($age) => $age->where(fn ($done) => $done->where('b.state', 'committed')->where('b.committed_at', '<', $cutoff))->orWhere(fn ($abandoned) => $abandoned->whereIn('b.state', ['abandoned', 'failed'])->where('a.created_at', '<', $cutoff))));
        })->orderBy('a.id')->limit($limit)->get(['a.id', 'a.tenant']);
        $deleted = 0;
        $actor = app(Redactor::class)->fingerprint('system:archive-prune');
        foreach ($candidates as $candidate) {
            $deleted += $this->erase($db, $candidate->id, $candidate->tenant, $actor, $policy, true) ? 1 : 0;
        }

        return $deleted;
    }

    private function erase(Connection $db, string $id, ?string $tenant, string $actor, array $policy, bool $expiredOnly = false): bool
    {
        $scope = IncidentScope::application();

        // Commit authorization before unlink: SQL and a filesystem cannot share a transaction.
        // If the acknowledgement or later cleanup fails, the durable tombstone is retryable.
        $authorized = $db->transaction(function () use ($db, $id, $tenant, $actor, $policy, $scope, $expiredOnly) {
            $db->table('security_incident_archive_capacity')->where('scope', $scope)->lockForUpdate()->first();
            $row = $db->table('security_incident_archives')->where('scope', $scope)->where('tenant', $tenant)->where('id', $id)->lockForUpdate()->first();
            if ($row === null || $row->state === 'deleting') {
                return true;
            }
            $now = IncidentDatabase::now($db);
            $batch = $db->table('security_incident_retention_batches')->where('scope', $scope)->where('id', $row->batch_id)->lockForUpdate()->first();
            if (($row->state === 'writing' && $row->lease_until > $now->format('Y-m-d H:i:s')) || ($expiredOnly && ! $this->expired($row, $batch, $policy, $now))) {
                return false;
            }
            $disk = $this->disk($policy);
            if (! hash_equals($disk->storageIdentity(), $row->storage_key)) {
                throw new \RuntimeException('Archive storage binding changed.');
            }
            $this->audit($db, $actor, 'removal_authorized', $id, $tenant, ['bytes' => IncidentArchiveManifest::integer($row->bytes)]);
            $db->table('security_incident_archives')->where('scope', $scope)->where('id', $id)->update(['state' => 'deleting']);

            return true;
        }, 5);
        if (! $authorized) {
            return false;
        }

        return $db->transaction(function () use ($db, $id, $tenant, $policy, $scope) {
            $capacity = $db->table('security_incident_archive_capacity')->where('scope', $scope)->lockForUpdate()->first();
            $row = $db->table('security_incident_archives')->where('scope', $scope)->where('tenant', $tenant)->where('id', $id)->lockForUpdate()->first();
            if ($row === null) {
                return true;
            }
            if ($row->state !== 'deleting' || $capacity === null || (int) $capacity->records < 1 || (int) $capacity->bytes < IncidentArchiveManifest::integer($row->stored_bytes)) {
                throw new \RuntimeException('Archive removal accounting inconsistent.');
            }
            $disk = $this->disk($policy);
            if (! hash_equals($disk->storageIdentity(), $row->storage_key)) {
                throw new \RuntimeException('Archive storage binding changed.');
            }
            if (! $disk->remove($scope, $id)) {
                return false;
            }
            $disk->syncDirectory($scope);
            $db->table('security_incident_archives')->where('scope', $scope)->where('id', $id)->delete();
            $db->table('security_incident_archive_capacity')->where('scope', $scope)->update(['records' => (int) $capacity->records - 1, 'bytes' => (int) $capacity->bytes - (int) $row->stored_bytes]);

            return true;
        });
    }

    private function expired(object $row, ?object $batch, array $policy, \DateTimeImmutable $now): bool
    {
        if (in_array($row->state, ['writing', 'failed'], true) && $row->receipt === null && ($batch === null || $batch->state !== 'committed')) {
            return $row->lease_until === null || $row->lease_until <= $now->format('Y-m-d H:i:s');
        }
        $anchor = $batch !== null && $batch->state === 'committed' ? $batch->committed_at : ($batch !== null && in_array($batch->state, ['abandoned', 'failed'], true) ? $row->created_at : null);

        return is_string($anchor) && $anchor < $now->modify('-'.$policy['days'].' days')->format('Y-m-d H:i:s');
    }

    private function context(): array
    {
        $policy = IncidentRetentionPolicy::load()['archive'];
        if (! $policy['enabled'] || ! function_exists('sodium_crypto_secretstream_xchacha20poly1305_init_push')) {
            throw new \RuntimeException('Private incident archives are unavailable.');
        }

        return [IncidentDatabase::connection(true), $policy];
    }

    private function disk(array $policy): PrivateQuarantineDisk
    {
        $root = $policy['path'] ?? storage_path('app/security-incident-archives');
        if (! is_string($root) || realpath(dirname($root)) === false) {
            throw new \RuntimeException('Archive storage requires an existing parent directory.');
        }

        return new PrivateQuarantineDisk($root);
    }

    private function id(string $id): void
    {
        if (! preg_match('/^[a-f0-9]{32}$/D', $id)) {
            throw new \InvalidArgumentException('Invalid archive identifier.');
        }
    }

    private function identity(?string $tenant, #[\SensitiveParameter] ?string $actor = null): void
    {
        if (($actor !== null && ! preg_match('/^[a-f0-9]{64}$/D', $actor)) || ($tenant !== null && ($tenant === '' || strlen($tenant) > 255 || preg_match('//u', $tenant) !== 1 || preg_match('/[\x00-\x1f\x7f]/', $tenant)))) {
            throw new \InvalidArgumentException('Invalid trusted archive identity.');
        }
    }

    private function deadline(?float $deadline): float
    {
        $now = hrtime(true) / 1e9;
        $deadline ??= $now + 30;
        if (! is_finite($deadline) || $deadline <= $now) {
            throw new \InvalidArgumentException('Invalid archive deadline.');
        }

        return min($deadline, $now + 30);
    }

    private function associated(object $row): string
    {
        return json_encode(['incident-archive-v1', $row->scope, $row->id, $row->tenant, $row->storage_key, IncidentArchiveManifest::integer($row->bytes)], JSON_THROW_ON_ERROR);
    }

    private function receipt(object $row, #[\SensitiveParameter] string $key): string
    {
        return hash_hmac('sha256', json_encode([$this->associated($row), $row->actor, $row->batch_id, $row->manifest, $row->digest, IncidentArchiveManifest::integer($row->stored_bytes), $row->created_at], JSON_THROW_ON_ERROR), $key);
    }

    private function summary(object $row): array
    {
        try {
            $manifest = is_string($row->manifest) && strlen($row->manifest) <= 65536 ? json_decode($row->manifest, true, 16, JSON_THROW_ON_ERROR) : null;
        } catch (\JsonException) {
            throw new \RuntimeException('Invalid persisted archive manifest.');
        }
        if (! is_array($manifest)) {
            throw new \RuntimeException('Invalid persisted archive manifest.');
        }
        $manifest = IncidentArchiveManifest::validate($manifest, $row->tenant, true);

        return ['id' => $row->id, 'state' => $row->state, 'bytes' => IncidentArchiveManifest::integer($row->bytes), 'digest' => $row->digest, 'records' => count($manifest['records']), 'manifest' => $manifest, 'created_at' => $row->created_at];
    }

    private function audit(Connection $db, string $actor, string $event, string $id, ?string $tenant, array $metadata): void
    {
        $db->table('security_audit_logs')->insert(['actor' => $actor, 'action' => 'incident.archive_'.$event, 'details' => json_encode(['scope' => IncidentScope::application(), 'id' => $id, 'tenant_key' => app(Redactor::class)->fingerprint(json_encode([$tenant], JSON_THROW_ON_ERROR))] + $metadata, JSON_THROW_ON_ERROR), 'created_at' => $db->raw('CURRENT_TIMESTAMP')]);
    }
}
