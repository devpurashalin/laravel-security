<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\IncidentArchiveStore;
use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;

/** Bounded retention; an authenticated durable archive precedes any archived deletion. */
final class IncidentRetention
{
    public function run(int $limit = 25, ?string $tenant = null, bool $allTenants = false): array
    {
        if ($limit < 1 || $limit > 100 || ($allTenants && $tenant !== null) || ($tenant !== null && ($tenant === '' || strlen($tenant) > 255))) {
            throw new \InvalidArgumentException('Invalid retention scope or budget.');
        }
        $policy = IncidentRetentionPolicy::load();
        $db = IncidentDatabase::connection(true);
        $scope = IncidentScope::application();
        $owner = bin2hex(random_bytes(16));
        $db->transaction(function () use ($db, $scope, $owner) {
            $db->table('security_incident_maintenance')->insertOrIgnore(['scope' => $scope]);
            $row = $db->table('security_incident_maintenance')->where('scope', $scope)->lockForUpdate()->first();
            $now = IncidentDatabase::now($db);
            if ($row === null || ($row->lease_until !== null && $row->lease_until > $now->format('Y-m-d H:i:s'))) {
                throw new \RuntimeException('Incident retention is already running.');
            }
            $db->table('security_incident_maintenance')->where('scope', $scope)->update(['owner' => $owner, 'lease_until' => $now->modify('+120 seconds')->format('Y-m-d H:i:s')]);
        }, 5);
        try {
            if ($policy['mode'] === 'archive') {
                $pending = $db->table('security_incident_retention_batches')->where('scope', $scope)->whereIn('state', ['captured', 'stored']);
                if (! $allTenants) {
                    $pending->where('tenant', $tenant);
                }
                foreach ($pending->orderBy('id')->limit(1)->get() as $batch) {
                    $archive = $db->table('security_incident_archives')->where('scope', $scope)->where('batch_id', $batch->id)->where('state', 'ready')->first();
                    if ($archive !== null) {
                        return $this->finish($db, $batch, $archive->id, $owner, $policy);
                    }
                    // A killed capture without a published artifact cannot authorize deletion.
                    $db->table('security_incident_retention_batches')->where('id', $batch->id)->whereIn('state', ['captured', 'stored'])->update(['state' => 'abandoned']);
                }
            }
            $query = $this->eligible($db, $policy);
            if (! $allTenants) {
                $query->where('tenant', $tenant);
            }
            $rows = $query->orderBy('id')->limit($limit)->get(['id', 'tenant']);
            if ($rows->isEmpty()) {
                return ['deleted' => 0, 'archived' => 0];
            }
            // One archive always has exactly one trusted tenant scope.
            $tenant = $rows->first()->tenant;
            $ids = $rows->where('tenant', $tenant)->pluck('id')->all();
            if ($policy['mode'] === 'delete') {
                return $db->transaction(function () use ($db, $ids, $tenant, $owner, $policy) {
                    $this->lease($db, $owner);
                    $rows = $this->eligible($db, $policy)->where('tenant', $tenant)->whereIn('id', $ids)->orderBy('id')->lockForUpdate()->get();
                    $ids = $rows->pluck('id')->all();
                    $this->audit($db, 'deleted', count($ids), null);
                    $count = $this->deleteRows($db, $ids, $tenant);

                    return ['deleted' => $count, 'archived' => 0];
                }, 5);
            }
            $batchId = bin2hex(random_bytes(16));
            $stream = PrivateExportWorkspace::open();
            try {
                $capture = app(IncidentArchiveWriter::class)->write($db, $ids, $tenant, $batchId, $stream, hrtime(true) / 1e9 + 30);
                $db->table('security_incident_retention_batches')->insert(['id' => $batchId, 'scope' => $scope, 'tenant' => $tenant, 'state' => 'captured', 'manifest' => json_encode($capture['manifest'], JSON_THROW_ON_ERROR), 'digest' => $capture['digest'], 'bytes' => $capture['bytes'], 'created_at' => $db->raw('CURRENT_TIMESTAMP')]);
                $archive = app(IncidentArchiveStore::class)->put($stream, $capture['bytes'], $capture['digest'], $capture['manifest'], $tenant, app(Redactor::class)->fingerprint('system:incident-retention'));
                $db->table('security_incident_retention_batches')->where('id', $batchId)->where('state', 'captured')->update(['state' => 'stored', 'archive_id' => $archive['id']]);
                $batch = $db->table('security_incident_retention_batches')->where('id', $batchId)->first();
                if ($batch === null) {
                    throw new \RuntimeException('Captured retention batch disappeared.');
                }

                return $this->finish($db, $batch, $archive['id'], $owner, $policy);
            } finally {
                fclose($stream);
            }
        } finally {
            $db->table('security_incident_maintenance')->where('scope', $scope)->where('owner', $owner)->update(['owner' => null, 'lease_until' => null]);
        }
    }

    private function finish(Connection $db, object $batch, string $archiveId, string $owner, array $policy): array
    {
        $reader = app(IncidentArchiveStore::class)->open($archiveId, $batch->tenant, app(Redactor::class)->fingerprint('system:incident-retention'));
        try {
            $proof = $reader->metadata();
            if ($proof['digest'] !== $batch->digest || $proof['bytes'] !== IncidentArchiveManifest::integer($batch->bytes) || json_encode($proof['manifest'], JSON_THROW_ON_ERROR) !== $batch->manifest) {
                throw new \RuntimeException('Archive does not authenticate the retention batch.');
            }

            return $db->transaction(function () use ($db, $batch, $archiveId, $proof, $owner, $policy) {
                $this->lease($db, $owner);
                $current = $db->table('security_incident_retention_batches')->where('id', $batch->id)->where('scope', IncidentScope::application())->lockForUpdate()->first();
                if ($current === null || ! in_array($current->state, ['captured', 'stored'], true) || $current->manifest !== $batch->manifest || $current->digest !== $batch->digest) {
                    throw new \RuntimeException('Retention batch changed.');
                }
                $ids = [];
                foreach ($proof['manifest']['records'] as $record) {
                    $row = $this->eligible($db, $policy)->where('tenant', $batch->tenant)->where('id', $record['id'])->lockForUpdate()->first();
                    if ($row === null || ! hash_equals($record['fingerprint'], IncidentArchiveManifest::fingerprint($row))) {
                        $db->table('security_incident_retention_batches')->where('id', $batch->id)->update(['state' => 'abandoned']);
                        $this->audit($db, 'capture_stale', 0, $archiveId);

                        return ['deleted' => 0, 'archived' => 0, 'stale' => true];
                    }
                    foreach (['security_incident_occurrences' => 'occurrence_rows', 'security_incident_history' => 'history_rows'] as $table => $field) {
                        if ($db->table($table)->where('incident_id', $row->id)->count() !== $record[$field]) {
                            $db->table('security_incident_retention_batches')->where('id', $batch->id)->update(['state' => 'abandoned']);
                            $this->audit($db, 'capture_stale', 0, $archiveId);

                            return ['deleted' => 0, 'archived' => 0, 'stale' => true];
                        }
                    }
                    $ids[] = $row->id;
                }
                $this->audit($db, 'archived', count($ids), $archiveId);
                $deleted = $this->deleteRows($db, $ids, $batch->tenant);
                $db->table('security_incident_retention_batches')->where('id', $batch->id)->update(['state' => 'committed', 'archive_id' => $archiveId, 'committed_at' => $db->raw('CURRENT_TIMESTAMP')]);

                return ['deleted' => $deleted, 'archived' => $deleted, 'archive_id' => $archiveId];
            }, 5);
        } finally {
            $reader->close();
        }
    }

    private function deleteRows(Connection $db, array $ids, ?string $tenant): int
    {
        $scope = IncidentScope::application();
        foreach (['security_incident_occurrences', 'security_incident_history', 'security_incident_findings'] as $table) {
            $children = $db->table($table)->whereIn('incident_id', $ids);
            if ($table !== 'security_incident_findings' && (clone $children)->where(fn ($q) => $q->whereNull('application_scope')->orWhere('application_scope', '!=', $scope))->exists()) {
                throw new \RuntimeException('Cannot prune history with inconsistent ownership.');
            }
            if ($table === 'security_incident_occurrences' && (clone $children)->where(fn ($q) => $tenant === null ? $q->whereNotNull('tenant') : $q->whereNull('tenant')->orWhere('tenant', '!=', $tenant))->exists()) {
                throw new \RuntimeException('Cannot prune another tenant history.');
            }
            $children->delete();
        }

        return $db->table('security_incidents')->where('application_scope', $scope)->where('tenant', $tenant)->whereIn('id', $ids)->delete();
    }

    private function eligible(Connection $db, array $policy): Builder
    {
        $now = IncidentDatabase::now($db);
        $cutoff = $now->modify('-'.$policy['days'].' days')->format('Y-m-d H:i:s');
        $legacy = $now->modify('-'.($policy['days'] + $policy['legacy_grace_days']).' days')->format('Y-m-d H:i:s');

        return $db->table('security_incidents')->where('application_scope', IncidentScope::application())->whereIn('status', $policy['statuses'])->where(fn ($q) => $q->where('recorded_at', '<', $cutoff)->orWhere(fn ($old) => $old->whereNull('recorded_at')->where('last_seen', '<', $legacy)));
    }

    private function lease(Connection $db, string $owner): void
    {
        $row = $db->table('security_incident_maintenance')->where('scope', IncidentScope::application())->where('owner', $owner)->lockForUpdate()->first();
        if ($row === null || $row->lease_until <= IncidentDatabase::now($db)->format('Y-m-d H:i:s')) {
            throw new \RuntimeException('Incident retention lease expired.');
        }
    }

    private function audit(Connection $db, string $event, int $count, ?string $archive): void
    {
        $db->table('security_audit_logs')->insert(['actor' => app(Redactor::class)->fingerprint('system:incident-retention'), 'action' => 'incident.retention_'.$event, 'details' => json_encode(['scope' => IncidentScope::application(), 'count' => $count, 'archive_id' => $archive], JSON_THROW_ON_ERROR), 'created_at' => $db->raw('CURRENT_TIMESTAMP')]);
    }
}
