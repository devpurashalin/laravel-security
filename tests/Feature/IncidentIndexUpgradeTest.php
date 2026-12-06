<?php

namespace DevpuraShalin\Security\Tests\Feature;

use DevpuraShalin\Security\Contracts\IncidentStore;
use DevpuraShalin\Security\Services\IncidentExportWriter;
use DevpuraShalin\Security\Services\IncidentFilters;
use DevpuraShalin\Security\Services\IncidentFindingIndex;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use Symfony\Component\HttpKernel\Exception\UnprocessableEntityHttpException;

final class IncidentIndexUpgradeTest extends TestCase
{
    private function envelope(string $id = 'fixture'): array
    {
        return ['id' => $id, 'tenant' => null, 'identity' => 'subject', 'path_hash' => 'path-pseudonym', 'score' => 90, 'action' => 'monitor', 'rules' => [['rule' => 'fixture.index', 'category' => 'resource', 'score' => 90, 'confidence' => .9]], 'occurred_at' => gmdate('c')];
    }

    public function test_bounded_audited_rebuild_indexes_assigned_history_and_never_adopts_foreign_or_legacy_rows(): void
    {
        config(['security.incidents.driver' => 'database']);
        $original = config('security.application');
        app(IncidentStore::class)->record($this->envelope('owned'));
        config(['security.application' => 'foreign-application']);
        app(IncidentStore::class)->record($this->envelope('foreign'));
        config(['security.application' => $original]);
        DB::table('security_incident_findings')->delete();
        DB::table('security_incidents')->update(['findings_index_version' => 0]);
        DB::table('security_incidents')->insert(['id' => 'legacy', 'score' => 20, 'action' => 'monitor', 'payload' => '{}', 'status' => 'open', 'first_seen' => now(), 'last_seen' => now()]);
        $this->artisan('security:incidents-reindex', ['--limit' => '1'])->expectsConfirmation('Confirm incidents-reindex?', false)->assertExitCode(1);
        self::assertSame(0, DB::table('security_incident_findings')->count());
        $this->artisan('security:incidents-reindex', ['--limit' => '1', '--force' => true, '--json' => true])->assertExitCode(0);
        self::assertSame(1, DB::table('security_incident_findings')->count());
        self::assertSame(1, DB::table('security_incidents')->where('findings_index_version', 1)->count());
        self::assertSame(2, DB::table('security_incidents')->where('findings_index_version', 0)->count());
        self::assertSame(1, DB::table('security_audit_logs')->where('action', 'incident.reindex')->count());
        self::assertSame(0, app(IncidentFindingIndex::class)->rebuild(1, 'console'));
    }

    public function test_later_occurrences_cannot_weaken_indexed_severity_or_confidence(): void
    {
        config(['security.incidents.driver' => 'database']);
        $store = app(IncidentStore::class);
        $data = $this->envelope('first');
        $store->record($data);
        $data['id'] = 'second';
        $data['rules'][0]['score'] = 70;
        $data['rules'][0]['confidence'] = .1;
        $store->record($data);
        self::assertSame(90, (int) DB::table('security_incident_findings')->value('score'));
        self::assertSame(.9, (float) DB::table('security_incident_findings')->value('confidence'));
        $data['id'] = 'third';
        $data['rules'][0]['score'] = 95;
        $data['rules'][0]['confidence'] = .99;
        $store->record($data);
        self::assertSame(1, DB::table('security_incidents')->count());
        self::assertSame(3, DB::table('security_incident_occurrences')->count());
        self::assertSame(95, (int) DB::table('security_incident_findings')->value('score'));
        self::assertSame(.99, (float) DB::table('security_incident_findings')->value('confidence'));
    }

    public function test_invalid_stored_metadata_and_known_secret_filters_never_enter_exception_argument_traces(): void
    {
        $previous = ini_set('zend.exception_ignore_args', '0');
        $stream = tmpfile();
        try {
            $secret = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjb250cm9sbGVkIn0.controlledSignature123456';
            try {
                IncidentFilters::validate(['search' => $secret]);
                self::fail('Known credential accepted as persisted search metadata.');
            } catch (UnprocessableEntityHttpException $error) {
                self::assertStringNotContainsString($secret, print_r($error->getTrace(), true));
            }
            try {
                app(IncidentExportWriter::class)->write([(object) ['payload' => '{"password":"controlled-private-malformed"']], $stream, 'json');
                self::fail('Malformed stored metadata exported.');
            } catch (\RuntimeException $error) {
                self::assertNull($error->getPrevious());
                self::assertStringNotContainsString('controlled-private-malformed', print_r($error->getTrace(), true));
            }
        } finally {
            fclose($stream);
            ini_set('zend.exception_ignore_args', $previous);
        }
    }

    public function test_rebuild_refuses_malformed_or_foreign_history_without_marking_it_indexed(): void
    {
        config(['security.incidents.driver' => 'database']);
        app(IncidentStore::class)->record($this->envelope());
        $original = DB::table('security_incidents')->value('payload');
        DB::table('security_incident_findings')->delete();
        foreach (['{"password":"controlled-private-index"', 'null', json_encode(array_replace(json_decode($original, true, 16, JSON_THROW_ON_ERROR), ['application' => 'foreign-application']), JSON_THROW_ON_ERROR)] as $payload) {
            DB::table('security_incidents')->update(['payload' => $payload, 'findings_index_version' => 0]);
            try {
                app(IncidentFindingIndex::class)->rebuild(10, 'operator');
                self::fail('Unverifiable history indexed.');
            } catch (\RuntimeException) {
                self::assertSame(0, (int) DB::table('security_incidents')->value('findings_index_version'));
                self::assertSame(0, DB::table('security_incident_findings')->count());
                self::assertSame(0, DB::table('security_audit_logs')->where('action', 'incident.reindex')->count());
            }
        }
    }
}
