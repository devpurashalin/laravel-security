<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\IncidentStore;
use DevpuraShalin\Security\Events\IncidentRecorded;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;

final class IncidentStorageBoundaryTest extends TestCase
{
    private function envelope(): array
    {
        return ['id' => str_repeat('a', 32), 'application' => 'application-a', 'tenant' => 'tenant-a', 'identity' => 'pseudonym', 'path_hash' => 'path-pseudonym', 'score' => 90, 'action' => 'monitor', 'rules' => [['rule' => 'test.rule', 'evidence' => ['private' => 'controlled-secret']]], 'occurred_at' => gmdate('c')];
    }

    public function test_direct_and_old_queued_payloads_are_redacted_before_storage_and_events(): void
    {
        config(['security.incidents.driver' => 'database']);
        Event::fake([IncidentRecorded::class]);
        $data = $this->envelope();
        $data['body'] = 'controlled-secret';
        $data['explanation'] = ['password' => 'controlled-secret', 'annotation' => 'Bearer controlled-secret'];
        app(IncidentStore::class)->record($data);
        foreach (['security_incidents', 'security_incident_occurrences'] as $table) {
            self::assertStringNotContainsString('controlled-secret', DB::table($table)->value('payload'));
        }
        Event::assertDispatched(IncidentRecorded::class, fn ($event) => ! str_contains(json_encode($event->incident, JSON_THROW_ON_ERROR), 'controlled-secret'));
    }

    public function test_same_occurrence_identity_in_two_applications_does_not_collide(): void
    {
        config(['security.incidents.driver' => 'database']);
        $store = app(IncidentStore::class);
        $data = $this->envelope();
        $store->record($data);
        $store->record($data);
        $data['application'] = 'application-b';
        $store->record($data);
        self::assertSame(2, DB::table('security_incidents')->count());
        self::assertSame(2, DB::table('security_incident_occurrences')->count());
        self::assertSame(2, (int) DB::table('security_incidents')->sum('occurrences'));
    }

    public function test_invalid_envelopes_are_rejected_without_partial_writes_or_events(): void
    {
        config(['security.incidents.driver' => 'database']);
        Event::fake([IncidentRecorded::class]);
        foreach (['score' => 101, 'action' => 'invented', 'tenant' => [], 'rules' => [], 'occurred_at' => 'unbounded-invalid-date'] as $key => $invalid) {
            $data = $this->envelope();
            $data[$key] = $invalid;
            try {
                app(IncidentStore::class)->record($data);
                self::fail('Invalid envelope accepted.');
            } catch (\InvalidArgumentException) {
                self::assertSame(0, DB::table('security_incidents')->count());
            }
        }
        Event::assertNotDispatched(IncidentRecorded::class);
    }
}
