<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use Illuminate\Database\Connection;

/** Capture aggregate, individual occurrences and review history in one bounded snapshot. */
final class IncidentArchiveWriter
{
    public function __construct(private Redactor $redactor, private IncidentEnvelope $envelopes, private IncidentSnapshot $snapshots) {}

    public function write(Connection $db, array $ids, ?string $tenant, string $batchId, mixed $output, float $deadline): array
    {
        if (! is_resource($output) || ! is_finite($deadline) || $ids === [] || count($ids) > 100 || ! preg_match('/^[a-f0-9]{32}$/D', $batchId)) {
            throw new \InvalidArgumentException('Invalid archive capture budget.');
        }
        foreach ($ids as $id) {
            if (! is_string($id) || ! preg_match('/^[A-Za-z0-9_-]{1,64}$/D', $id)) {
                throw new \InvalidArgumentException('Invalid archive incident identifier.');
            }
        }
        if (count(array_unique($ids)) !== count($ids)) {
            throw new \InvalidArgumentException('Duplicate archive incident identifiers.');
        }
        $scope = IncidentScope::application();

        return $this->snapshots->read($db, function () use ($db, $ids, $tenant, $batchId, $output, $deadline, $scope) {
            $bytes = 0;
            $hash = hash_init('sha256');
            $emit = static function (string $chunk) use ($output, $deadline, &$bytes, $hash): void {
                if (hrtime(true) / 1e9 >= $deadline || strlen($chunk) > 33554432 - $bytes) {
                    throw new \RuntimeException('Archive byte or generation deadline exceeded.');
                }
                $offset = 0;
                while ($offset < strlen($chunk)) {
                    $written = fwrite($output, substr($chunk, $offset));
                    if ($written === false || $written === 0) {
                        throw new \RuntimeException('Archive workspace write failed.');
                    }
                    $offset += $written;
                }
                hash_update($hash, $chunk);
                $bytes += strlen($chunk);
            };
            $emit('{"protocol":1,"records":[');
            $manifest = ['protocol' => 1, 'scope' => $scope, 'tenant_key' => $this->redactor->fingerprint(json_encode([$tenant], JSON_THROW_ON_ERROR)), 'batch_id' => $batchId, 'records' => []];
            $occurrenceTotal = 0;
            $historyTotal = 0;
            $parents = $db->table('security_incidents')->where('application_scope', $scope)->where('tenant', $tenant)->whereIn('id', $ids)->orderBy('id')->lazyById(25);
            foreach ($parents as $row) {
                $aggregate = $this->aggregate($row, $scope, $tenant);
                $emit(($manifest['records'] === [] ? '' : ',').'{"aggregate":'.json_encode($aggregate, JSON_THROW_ON_ERROR).',"occurrences":[');
                $occurrences = 0;
                foreach ($db->table('security_incident_occurrences')->where('incident_id', $row->id)->orderBy('id')->lazyById(25) as $occurrence) {
                    if (++$occurrenceTotal > 10000 || $occurrence->application_scope !== $scope || $occurrence->tenant !== $tenant) {
                        throw new \RuntimeException('Archive occurrence ownership or budget invalid.');
                    }
                    $payload = $this->payload($occurrence->payload, $scope, $tenant);
                    $record = ['id' => $occurrence->id, 'occurred_at' => $payload['occurred_at'], 'recorded_at' => $this->annotation($occurrence->recorded_at ?? $occurrence->occurred_at, 64), 'legacy_receipt_timestamp' => $occurrence->recorded_at === null, 'score' => IncidentArchiveManifest::integer($occurrence->score), 'action' => $occurrence->action, 'metadata' => $payload];
                    if ($record['score'] !== $payload['score'] || $record['action'] !== $payload['action']) {
                        throw new \RuntimeException('Archive occurrence decision invalid.');
                    }
                    $emit(($occurrences++ === 0 ? '' : ',').json_encode($record, JSON_THROW_ON_ERROR));
                }
                if ($occurrences > $aggregate['occurrences']) {
                    throw new \RuntimeException('Archive aggregate count is inconsistent.');
                }
                $emit('],"missing_individual_records":'.($aggregate['occurrences'] - $occurrences).',"history":[');
                $history = 0;
                foreach ($db->table('security_incident_history')->where('incident_id', $row->id)->orderBy('id')->lazyById(25) as $entry) {
                    if (++$historyTotal > 10000 || $entry->application_scope !== $scope) {
                        throw new \RuntimeException('Archive review history ownership or budget invalid.');
                    }
                    $details = $this->decode($entry->details, 16384);
                    $safe = $this->redactor->clean(array_intersect_key($details, array_flip(['before', 'after', 'assignee'])));
                    $safe['resolution'] = $this->annotation($details['resolution'] ?? null, 2000);
                    $actor = is_string($entry->actor) && preg_match('/^[a-f0-9]{64}$/D', $entry->actor) ? $entry->actor : $this->redactor->fingerprint((string) $entry->actor);
                    $record = ['revision' => IncidentArchiveManifest::integer($entry->revision), 'actor' => $actor, 'status' => $this->annotation($entry->status, 20), 'details' => $safe, 'created_at' => $this->annotation($entry->created_at, 64), 'format_version' => IncidentArchiveManifest::integer($entry->format_version)];
                    $emit(($history++ === 0 ? '' : ',').json_encode($record, JSON_THROW_ON_ERROR));
                }
                $emit(']}');
                $manifest['records'][] = ['id' => $row->id, 'fingerprint' => IncidentArchiveManifest::fingerprint($row), 'occurrence_rows' => $occurrences, 'history_rows' => $history];
            }
            if (count($manifest['records']) !== count($ids)) {
                throw new \RuntimeException('Archive capture did not find every requested scoped incident.');
            }
            $manifest = IncidentArchiveManifest::validate($manifest, $tenant);
            $emit('],"manifest":'.json_encode($manifest, JSON_THROW_ON_ERROR).'}');
            if (! fflush($output)) {
                throw new \RuntimeException('Archive workspace flush failed.');
            }

            return ['bytes' => $bytes, 'digest' => hash_final($hash), 'manifest' => $manifest];
        });
    }

    private function aggregate(#[\SensitiveParameter] object $row, string $scope, ?string $tenant): array
    {
        $payload = $this->payload($row->payload, $scope, $tenant);
        $score = IncidentArchiveManifest::integer($row->score);
        if ($score !== $payload['score'] || $row->action !== $payload['action'] || ! in_array($row->status, array_merge(IncidentManager::STATUSES, ['open', 'reviewed']), true)) {
            throw new \RuntimeException('Archive aggregate decision invalid.');
        }

        return ['id' => $row->id, 'score' => $score, 'action' => $row->action, 'status' => $row->status, 'occurrences' => IncidentArchiveManifest::integer($row->occurrences), 'first_seen' => $this->annotation($row->first_seen, 64), 'last_seen' => $this->annotation($row->last_seen, 64), 'recorded_at' => $this->annotation($row->recorded_at, 64), 'timestamp_basis' => $row->event_times_verified ? 'event' : 'legacy_or_mixed', 'revision' => IncidentArchiveManifest::integer($row->revision), 'assignee' => $this->annotation($row->assignee, 128), 'resolution' => $this->annotation($row->resolution, 2000), 'metadata' => $payload];
    }

    private function payload(#[\SensitiveParameter] mixed $json, string $scope, ?string $tenant): array
    {
        $payload = $this->envelopes->prepare($this->decode($json, 65536));
        if (! hash_equals($scope, $payload['application_scope']) || $payload['tenant'] !== $tenant) {
            throw new \RuntimeException('Archive incident ownership invalid.');
        }

        return $payload;
    }

    private function annotation(#[\SensitiveParameter] mixed $value, int $limit): ?string
    {
        if ($value === null) {
            return null;
        }
        if (! is_string($value) || strlen($value) > 8192) {
            throw new \RuntimeException('Invalid archived annotation.');
        }

        return $this->redactor->text($value, $limit);
    }

    private function decode(#[\SensitiveParameter] mixed $json, int $maximum): array
    {
        if (! is_string($json) || strlen($json) > $maximum) {
            throw new \RuntimeException('Archived metadata exceeds its budget.');
        }
        try {
            $value = json_decode($json, true, 16, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new \RuntimeException('Invalid archived metadata.');
        }
        if (! is_array($value)) {
            throw new \RuntimeException('Invalid archived metadata.');
        }

        return $value;
    }
}
