<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\IncidentStore;
use DevpuraShalin\Security\Events\IncidentRecorded;
use DevpuraShalin\Security\Exceptions\DuplicateOccurrence;
use Illuminate\Support\Facades\Log;

final class ConfiguredIncidentStore implements IncidentStore
{
    public function record(array $incident): void
    {
        $incident = app(IncidentEnvelope::class)->prepare($incident);
        if (config('security.incidents.driver') === 'database') {
            $db = IncidentDatabase::connection(true);
            $bucket = substr($incident['occurred_at'], 0, 13);
            $tuples = array_map(static fn ($rule) => [$rule['rule'], $rule['category'], $rule['component']], $incident['rules']);
            sort($tuples);
            $key = hash('sha256', json_encode([$incident['application_scope'], $incident['tenant'], $incident['identity'], $incident['path_hash'], $incident['action'], $incident['score'], $tuples, $bucket], JSON_THROW_ON_ERROR));
            try {
                $db->transaction(function () use ($db, $incident, $key) {
                    // Adopted pre-scope occurrence IDs retain their original value.
                    $legacyOccurrence = hash('sha256', json_encode([$incident['tenant'], $incident['id']], JSON_THROW_ON_ERROR));
                    if ($db->table('security_incident_occurrences')->where('id', $legacyOccurrence)->where('application_scope', $incident['application_scope'])->where('tenant', $incident['tenant'])->exists()) {
                        throw new DuplicateOccurrence;
                    }
                    $now = $db->raw('CURRENT_TIMESTAMP');
                    $eventTime = (new \DateTimeImmutable($incident['occurred_at']))->format('Y-m-d H:i:s');
                    $db->table('security_incidents')->insertOrIgnore(['id' => $key, 'application_scope' => $incident['application_scope'], 'tenant' => $incident['tenant'], 'score' => $incident['score'], 'action' => $incident['action'], 'payload' => json_encode($incident, JSON_THROW_ON_ERROR), 'occurrences' => 0, 'status' => 'new', 'first_seen' => $eventTime, 'last_seen' => $eventTime, 'recorded_at' => $now, 'event_times_verified' => true]);
                    $occurrenceId = hash('sha256', json_encode([$incident['application_scope'], $incident['tenant'], $incident['id']], JSON_THROW_ON_ERROR));
                    $added = $db->table('security_incident_occurrences')->insertOrIgnore(['id' => $occurrenceId, 'application_scope' => $incident['application_scope'], 'incident_id' => $key, 'tenant' => $incident['tenant'], 'correlation' => $incident['correlation'] ?? null, 'score' => $incident['score'], 'action' => $incident['action'], 'payload' => json_encode($incident, JSON_THROW_ON_ERROR), 'occurred_at' => $eventTime, 'recorded_at' => $now]);
                    if ($added !== 1) {
                        throw new DuplicateOccurrence;
                    }
                    $aggregate = $db->table('security_incidents')->where('id', $key);
                    (clone $aggregate)->update(['occurrences' => $db->raw('occurrences + 1'), 'recorded_at' => $now]);
                    (clone $aggregate)->where('first_seen', '>', $eventTime)->update(['first_seen' => $eventTime]);
                    (clone $aggregate)->where('last_seen', '<', $eventTime)->update(['last_seen' => $eventTime]);
                    app(IncidentFindingIndex::class)->write($db, $key, $incident['rules']);

                }, 5);
            } catch (DuplicateOccurrence) {
                return;
            }
        } else {
            Log::channel(config('security.incidents.channel'))->warning('Security Shield incident', $incident);
        }
        event(new IncidentRecorded($incident));
    }
}
