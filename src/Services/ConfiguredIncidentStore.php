<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\IncidentStore;
use DevpuraShalin\Security\Events\IncidentRecorded;
use DevpuraShalin\Security\Exceptions\DuplicateOccurrence;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;

final class ConfiguredIncidentStore implements IncidentStore
{
    public function record(array $incident): void
    {
        $incident = app(IncidentEnvelope::class)->prepare($incident);
        if (config('security.incidents.driver') === 'database') {
            $bucket = substr($incident['occurred_at'], 0, 13);
            $tuples = array_map(static fn ($rule) => [$rule['rule'], $rule['category'], $rule['component']], $incident['rules']);
            sort($tuples);
            $key = hash('sha256', json_encode([$incident['application_scope'], $incident['tenant'], $incident['identity'], $incident['path_hash'], $incident['action'], $incident['score'], $tuples, $bucket], JSON_THROW_ON_ERROR));
            try {
                DB::transaction(function () use ($incident, $key) {
                    $now = now();
                    DB::table('security_incidents')->insertOrIgnore(['id' => $key, 'application_scope' => $incident['application_scope'], 'tenant' => $incident['tenant'], 'score' => $incident['score'], 'action' => $incident['action'], 'payload' => json_encode($incident, JSON_THROW_ON_ERROR), 'occurrences' => 0, 'status' => 'new', 'first_seen' => $now, 'last_seen' => $now]);
                    $occurrenceId = hash('sha256', json_encode([$incident['application_scope'], $incident['tenant'], $incident['id']], JSON_THROW_ON_ERROR));
                    $added = DB::table('security_incident_occurrences')->insertOrIgnore(['id' => $occurrenceId, 'application_scope' => $incident['application_scope'], 'incident_id' => $key, 'tenant' => $incident['tenant'], 'correlation' => $incident['correlation'] ?? null, 'score' => $incident['score'], 'action' => $incident['action'], 'payload' => json_encode($incident, JSON_THROW_ON_ERROR), 'occurred_at' => $now]);
                    if ($added !== 1) {
                        throw new DuplicateOccurrence;
                    }
                    DB::table('security_incidents')->where('id', $key)->update(['occurrences' => DB::raw('occurrences + 1'), 'last_seen' => $now]);
                    app(IncidentFindingIndex::class)->write(DB::connection(), $key, $incident['rules']);

                });
            } catch (DuplicateOccurrence) {
                return;
            }
        } else {
            Log::channel(config('security.incidents.channel'))->warning('Security Shield incident', $incident);
        }
        event(new IncidentRecorded($incident));
    }
}
