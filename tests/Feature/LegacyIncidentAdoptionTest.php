<?php

namespace DevpuraShalin\Security\Tests\Feature;

use DevpuraShalin\Security\Contracts\IncidentStore;
use DevpuraShalin\Security\Events\IncidentRecorded;
use DevpuraShalin\Security\Services\IncidentScope;
use DevpuraShalin\Security\Services\LegacyIncidentAdopter;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;

final class LegacyIncidentAdoptionTest extends TestCase
{
    private function payload(string $application = 'owned'): array
    {
        return ['id' => 'original-occurrence', 'application' => $application === 'owned' ? config('security.application') : $application, 'tenant' => null, 'identity' => 'pseudonym', 'path_hash' => 'pseudonym', 'score' => 90, 'action' => 'monitor', 'rules' => [['rule' => 'fixture.legacy', 'category' => 'resource', 'score' => 90]], 'occurred_at' => '2026-01-01T00:00:00+00:00'];
    }

    private function legacy(array $payload, int $count = 1): void
    {
        DB::table('security_incidents')->insert(['id' => 'legacy', 'score' => 90, 'action' => 'monitor', 'payload' => json_encode($payload, JSON_THROW_ON_ERROR), 'occurrences' => $count, 'status' => 'open', 'resolution' => 'password="controlled-private-value"', 'first_seen' => now(), 'last_seen' => now()]);
    }

    public function test_reviewed_accepted_baseline_aggregate_preserves_unknown_occurrences_without_inventing_rows(): void
    {
        Event::fake([IncidentRecorded::class]);
        $this->legacy($this->payload(), 5);
        $this->artisan('security:incidents-adopt', ['value' => 'legacy', '--force' => true, '--reason' => 'Reviewed inventory'])->assertExitCode(2);
        self::assertNull(DB::table('security_incidents')->value('application_scope'));
        $this->artisan('security:incidents-adopt', ['value' => 'legacy', '--force' => true, '--confirm-legacy-ownership' => true, '--reason' => 'Reviewed inventory password="controlled-private-value"', '--json' => true])->assertExitCode(0);
        self::assertSame(IncidentScope::application(), DB::table('security_incidents')->value('application_scope'));
        self::assertSame(5, (int) DB::table('security_incidents')->value('occurrences'));
        self::assertSame(0, DB::table('security_incident_occurrences')->count());
        self::assertSame(1, DB::table('security_incident_findings')->count());
        $audit = json_decode(DB::table('security_audit_logs')->where('action', 'incident.adopt')->value('details'), true, 8, JSON_THROW_ON_ERROR);
        self::assertSame(5, $audit['missing_individual_records']);
        self::assertStringNotContainsString('controlled-private-value', json_encode($audit, JSON_THROW_ON_ERROR));
        self::assertStringNotContainsString('controlled-private-value', DB::table('security_incidents')->value('resolution'));
        self::assertFalse(app(LegacyIncidentAdopter::class)->adopt('legacy', 'operator', 'Already reviewed', true)['adopted']);
        self::assertSame(1, DB::table('security_audit_logs')->where('action', 'incident.adopt')->count());
        Event::assertNotDispatched(IncidentRecorded::class);
    }

    public function test_foreign_child_rolls_back_all_prior_adoption_changes(): void
    {
        $payload = $this->payload();
        $this->legacy($payload, 2);
        foreach (['a' => $payload, 'z' => $this->payload('foreign')] as $id => $child) {
            DB::table('security_incident_occurrences')->insert(['id' => $id, 'incident_id' => 'legacy', 'tenant' => null, 'score' => 90, 'action' => 'monitor', 'payload' => json_encode($child, JSON_THROW_ON_ERROR), 'occurred_at' => now()]);
        }
        try {
            app(LegacyIncidentAdopter::class)->adopt('legacy', 'operator', 'Reviewed inventory', true);
            self::fail('Mixed application history adopted.');
        } catch (\RuntimeException) {
            self::assertNull(DB::table('security_incidents')->value('application_scope'));
            self::assertSame(2, DB::table('security_incident_occurrences')->whereNull('application_scope')->count());
            self::assertSame(0, DB::table('security_audit_logs')->where('action', 'incident.adopt')->count());
        }
    }

    public function test_unattributed_history_requires_separate_review_and_cannot_override_a_foreign_label(): void
    {
        $payload = $this->payload();
        unset($payload['application']);
        $this->legacy($payload);
        try {
            app(LegacyIncidentAdopter::class)->adopt('legacy', 'operator', 'Reviewed inventory', true);
            self::fail('Unattributed history automatically claimed.');
        } catch (\RuntimeException) {
            self::assertNull(DB::table('security_incidents')->value('application_scope'));
        }
        self::assertTrue(app(LegacyIncidentAdopter::class)->adopt('legacy', 'operator', 'Explicit unattributed ownership review', true, true)['adopted']);
        DB::table('security_incidents')->update(['application_scope' => null, 'payload' => json_encode($this->payload('foreign'), JSON_THROW_ON_ERROR)]);
        $this->expectException(\RuntimeException::class);
        app(LegacyIncidentAdopter::class)->adopt('legacy', 'operator', 'Must not override foreign data', true, true);
    }

    public function test_adopted_legacy_occurrence_ids_prevent_retry_inflation_after_namespace_upgrade(): void
    {
        config(['security.incidents.driver' => 'database']);
        $payload = $this->payload();
        $this->legacy($payload);
        $oldId = hash('sha256', json_encode([null, $payload['id']], JSON_THROW_ON_ERROR));
        DB::table('security_incident_occurrences')->insert(['id' => $oldId, 'incident_id' => 'legacy', 'tenant' => null, 'score' => 90, 'action' => 'monitor', 'payload' => json_encode($payload, JSON_THROW_ON_ERROR), 'occurred_at' => now()]);
        app(LegacyIncidentAdopter::class)->adopt('legacy', 'operator', 'Verified old worker payload', true);
        app(IncidentStore::class)->record($payload);
        self::assertSame(1, DB::table('security_incidents')->count());
        self::assertSame(1, DB::table('security_incident_occurrences')->count());
        self::assertSame(1, (int) DB::table('security_incidents')->value('occurrences'));
    }
}
