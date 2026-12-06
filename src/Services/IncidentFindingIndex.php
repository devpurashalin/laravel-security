<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use Illuminate\Database\Connection;
use Illuminate\Support\Facades\DB;

final class IncidentFindingIndex
{
    /** @internal Rules have passed IncidentEnvelope validation and redaction. */
    public function write(Connection $db, string $id, array $rules): void
    {
        foreach ($rules as $rule) {
            $findingId = hash('sha256', json_encode([$id, $rule['rule'], $rule['category'], $rule['component']], JSON_THROW_ON_ERROR));
            $query = $db->table('security_incident_findings')->where('id', $findingId);
            $db->table('security_incident_findings')->insertOrIgnore(['id' => $findingId, 'incident_id' => $id, 'rule_id' => $rule['rule'], 'category' => $rule['category'], 'severity' => $rule['severity'], 'score' => $rule['score'], 'confidence' => $rule['confidence'], 'component' => $rule['component']]);
            (clone $query)->where('score', '<', $rule['score'])->update(['score' => $rule['score'], 'severity' => $rule['severity']]);
            (clone $query)->where('confidence', '<', $rule['confidence'])->update(['confidence' => $rule['confidence']]);
        }
        $db->table('security_incidents')->where('id', $id)->update(['findings_index_version' => 1]);
    }

    /** Trusted operator SDK: bounded rebuild of this application's assigned rows only. */
    public function rebuild(int $limit, string $actor): int
    {
        if ($limit < 1 || $limit > 1000 || $actor === '' || strlen($actor) > 255) {
            throw new \InvalidArgumentException('Invalid finding index rebuild arguments.');
        }
        $db = DB::connection();
        if ($db->transactionLevel() !== 0) {
            throw new \RuntimeException('Finding index rebuild requires an autonomous operation.');
        }
        $scope = IncidentScope::application();
        $actor = app(Redactor::class)->fingerprint($actor);
        $ids = $db->table('security_incidents')->where('application_scope', $scope)->where('findings_index_version', 0)->orderBy('id')->limit($limit)->pluck('id');
        $indexed = 0;
        foreach ($ids as $id) {
            $indexed += $db->transaction(function () use ($db, $scope, $actor, $id) {
                $row = $db->table('security_incidents')->where('application_scope', $scope)->where('id', $id)->where('findings_index_version', 0)->lockForUpdate()->first();
                if ($row === null) {
                    return 0;
                }
                if (! is_string($row->payload) || strlen($row->payload) > 65536) {
                    throw new \RuntimeException('Stored incident cannot be indexed.');
                }
                $payload = $this->decode($row->payload);
                $incident = app(IncidentEnvelope::class)->prepare($payload);
                if (! hash_equals($scope, $incident['application_scope']) || $incident['tenant'] !== $row->tenant) {
                    throw new \RuntimeException('Stored incident ownership cannot be verified.');
                }
                $this->write($db, $id, $incident['rules']);
                $db->table('security_audit_logs')->insert(['actor' => $actor, 'action' => 'incident.reindex', 'details' => json_encode(['scope' => $scope, 'id' => $id, 'version' => 1], JSON_THROW_ON_ERROR), 'created_at' => now()]);

                return 1;
            });
        }

        return $indexed;
    }

    private function decode(#[\SensitiveParameter] string $payload): array
    {
        try {
            $value = json_decode($payload, true, 16, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new \RuntimeException('Invalid stored incident metadata.');
        }
        if (! is_array($value)) {
            throw new \RuntimeException('Invalid stored incident metadata.');
        }

        return $value;
    }
}
