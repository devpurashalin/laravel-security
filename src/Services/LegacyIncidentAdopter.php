<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

/** Explicit operator-reviewed adoption; first-payload labels alone do not prove ownership. */
final class LegacyIncidentAdopter
{
    public function adopt(string $id, string $actor, #[\SensitiveParameter] string $reason, bool $confirmed, bool $allowUnattributed = false): array
    {
        if (! $confirmed || ! preg_match('/^[A-Za-z0-9_-]{1,64}$/D', $id) || $actor === '' || strlen($actor) > 255 || trim($reason) === '' || strlen($reason) > 8000 || mb_strlen($reason) > 2000) {
            throw new \InvalidArgumentException('Explicit reviewed ownership and a bounded reason are required.');
        }
        $application = config('security.application');
        if (! is_string($application)) {
            throw new \InvalidArgumentException('Invalid incident application.');
        }
        $scope = IncidentScope::application($application);
        $db = IncidentDatabase::connection(true);
        if ($db->transactionLevel() !== 0) {
            throw new \RuntimeException('Legacy adoption requires an autonomous operation.');
        }
        $redactor = app(Redactor::class);
        $actor = $redactor->fingerprint($actor);
        $reason = $redactor->text($reason, 2000);

        return $db->transaction(function () use ($db, $id, $scope, $application, $actor, $reason, $allowUnattributed, $redactor) {
            $row = $db->table('security_incidents')->where('id', $id)->lockForUpdate()->first();
            if ($row === null || ($row->application_scope !== null && ! hash_equals($scope, $row->application_scope))) {
                throw new \RuntimeException('Legacy incident unavailable in this application.');
            }
            if ($row->application_scope !== null) {
                return ['id' => $id, 'adopted' => false, 'already_owned' => true];
            }
            $before = $this->decode($row->payload);
            $incident = $this->prepare($before, $application, $row->tenant, $allowUnattributed);
            if ($incident['score'] !== (int) $row->score || $incident['action'] !== $row->action) {
                throw new \RuntimeException('Legacy aggregate decision cannot be verified.');
            }
            $deadline = hrtime(true) / 1e9 + 30;
            $children = 0;
            $bytes = strlen($row->payload);
            $occurrences = $db->table('security_incident_occurrences')->where('incident_id', $id)->orderBy('id')->lockForUpdate()->lazyById(25);
            foreach ($occurrences as $occurrence) {
                $children++;
                $bytes += is_string($occurrence->payload) ? strlen($occurrence->payload) : 65537;
                if ($children > 500 || $bytes > 16777216 || hrtime(true) / 1e9 >= $deadline || $occurrence->tenant !== $row->tenant || ($occurrence->application_scope !== null && ! hash_equals($scope, $occurrence->application_scope))) {
                    throw new \RuntimeException('Legacy occurrence ownership or review budget cannot be verified.');
                }
                $prepared = $this->prepare($this->decode($occurrence->payload), $application, $row->tenant, $allowUnattributed);
                if ($prepared['score'] !== (int) $occurrence->score || $prepared['action'] !== $occurrence->action) {
                    throw new \RuntimeException('Legacy occurrence decision cannot be verified.');
                }
                $db->table('security_incident_occurrences')->where('id', $occurrence->id)->where('incident_id', $id)->update(['application_scope' => $scope, 'payload' => json_encode($prepared, JSON_THROW_ON_ERROR), 'correlation' => $prepared['correlation'] ?? null]);
            }
            if ($children > (int) $row->occurrences) {
                throw new \RuntimeException('Legacy occurrence count is inconsistent.');
            }
            $changes = ['application_scope' => $scope, 'payload' => json_encode($incident, JSON_THROW_ON_ERROR)];
            if ($row->resolution !== null) {
                if (! is_string($row->resolution) || strlen($row->resolution) > 8192) {
                    throw new \RuntimeException('Legacy resolution exceeds the review budget.');
                }
                $changes['resolution'] = $redactor->text($row->resolution, 2000);
            }
            $db->table('security_incidents')->where('id', $id)->whereNull('application_scope')->update($changes);
            app(IncidentFindingIndex::class)->write($db, $id, $incident['rules']);
            $db->table('security_audit_logs')->insert(['actor' => $actor, 'action' => 'incident.adopt', 'details' => json_encode(['scope' => $scope, 'id' => $id, 'reason' => $reason, 'reviewed_ownership' => true, 'allow_unattributed' => $allowUnattributed, 'individual_records' => $children, 'aggregate_occurrences' => (int) $row->occurrences, 'missing_individual_records' => (int) $row->occurrences - $children, 'before_digest' => hash('sha256', $row->payload)], JSON_THROW_ON_ERROR), 'created_at' => $db->raw('CURRENT_TIMESTAMP')]);

            return ['id' => $id, 'adopted' => true, 'individual_records' => $children, 'aggregate_occurrences' => (int) $row->occurrences, 'missing_individual_records' => (int) $row->occurrences - $children];
        }, 5);
    }

    private function prepare(#[\SensitiveParameter] array $payload, string $application, ?string $tenant, bool $allowUnattributed): array
    {
        if (array_key_exists('application', $payload)) {
            if (! is_string($payload['application']) || ! hash_equals($application, $payload['application'])) {
                throw new \RuntimeException('Foreign legacy application cannot be adopted.');
            }
        } elseif (! $allowUnattributed) {
            throw new \RuntimeException('Unattributed legacy data requires explicit operator review.');
        }
        if (($payload['tenant'] ?? null) !== $tenant) {
            throw new \RuntimeException('Legacy tenant cannot be verified.');
        }
        $payload['application'] = $application;
        $prepared = app(IncidentEnvelope::class)->prepare($payload);
        if ($prepared['tenant'] !== $tenant) {
            throw new \RuntimeException('Legacy tenant is not a safe identifier.');
        }

        return $prepared;
    }

    private function decode(#[\SensitiveParameter] mixed $json): array
    {
        if (! is_string($json) || strlen($json) > 65536) {
            throw new \RuntimeException('Legacy incident exceeds the review budget.');
        }
        try {
            $value = json_decode($json, true, 16, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new \RuntimeException('Invalid legacy incident metadata.');
        }
        if (! is_array($value)) {
            throw new \RuntimeException('Invalid legacy incident metadata.');
        }

        return $value;
    }
}
