<?php

namespace DevpuraShalin\Security\Tests\Feature;

use DevpuraShalin\Security\Contracts\IncidentStore;
use DevpuraShalin\Security\Services\IncidentExportWriter;
use DevpuraShalin\Security\Services\IncidentScope;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Foundation\Auth\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;

final class IncidentSearchExportTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('security.dashboard.enabled', true);
        $app['config']->set('security.incidents.driver', 'database');
    }

    private function login(): void
    {
        $user = new User;
        $user->id = 1;
        $this->actingAs($user);
        Gate::define('viewSecurityShield', fn ($user) => true);
        Gate::define('manageSecurityIncidents', fn ($user) => true);
        Gate::define('exportSecurityIncidents', fn ($user) => true);
    }

    private function incident(string $id, string $category, int $score, ?string $tenant = null): string
    {
        app(IncidentStore::class)->record(['id' => $id, 'tenant' => $tenant, 'identity' => 'subject-'.$id, 'path_hash' => 'path-pseudonym', 'correlation' => 'correlation-'.$id, 'score' => $score, 'action' => 'monitor', 'rules' => [['rule' => 'fixture.'.$category, 'category' => $category, 'score' => $score, 'confidence' => .9]], 'occurred_at' => gmdate('c')]);

        return DB::table('security_incidents')->where('score', $score)->where('tenant', $tenant)->value('id');
    }

    public function test_real_indexed_filters_search_dates_and_sort_preserve_scope(): void
    {
        $this->login();
        $critical = $this->incident('critical', 'sql_injection', 90);
        $low = $this->incident('low', 'resource', 20);
        $foreign = $this->incident('foreign', 'sql_injection', 99, 'foreign-tenant');
        DB::table('security_incidents')->where('id', $low)->update(['first_seen' => '2020-01-01 00:00:00', 'last_seen' => '2020-01-02 00:00:00']);
        $this->get('/security-shield?category=sql_injection&severity=critical&score=80&from=2021-01-01')->assertOk()->assertSee('/incidents/'.$critical, false)->assertDontSee('/incidents/'.$low, false)->assertDontSee('/incidents/'.$foreign, false);
        foreach (['fixture.sql_injection', 'correlation-critical', $critical] as $search) {
            $this->get('/security-shield?search='.urlencode($search))->assertOk()->assertSee('/incidents/'.$critical, false)->assertDontSee('/incidents/'.$low, false);
        }
        $this->get('/security-shield?until=2020-12-31')->assertOk()->assertSee('/incidents/'.$low, false)->assertDontSee('/incidents/'.$critical, false);
        $html = $this->get('/security-shield?sort=score&direction=asc')->assertOk()->getContent();
        self::assertLessThan(strpos($html, '/incidents/'.$critical), strpos($html, '/incidents/'.$low));
        $this->getJson('/security-shield?sort=score%20desc%3Bdrop%20table')->assertUnprocessable();
        $this->getJson('/security-shield?from=2025-02-30')->assertUnprocessable();
        $this->getJson('/security-shield?search=%25')->assertUnprocessable();
        self::assertSame(3, DB::table('security_incidents')->count());
    }

    public function test_csv_and_json_export_the_same_filtered_safe_metadata_and_audit_before_bytes(): void
    {
        $this->login();
        $id = $this->incident('critical', 'sql_injection', 90);
        $this->incident('low', 'resource', 20);
        DB::table('security_incidents')->where('id', $id)->update(['resolution' => ' =HYPERLINK("https://example.invalid") password="controlled-private-note"']);
        $csv = $this->get('/security-shield/export?format=csv&severity=critical')->assertOk()->assertHeader('X-Content-Type-Options', 'nosniff')->streamedContent();
        self::assertStringContainsString("' =HYPERLINK", $csv);
        self::assertStringNotContainsString('controlled-private-note', $csv);
        $json = $this->get('/security-shield/export?format=json&severity=critical')->assertOk()->streamedContent();
        $records = json_decode($json, true, 16, JSON_THROW_ON_ERROR);
        self::assertCount(1, $records);
        self::assertSame($id, $records[0]['id']);
        self::assertArrayNotHasKey('payload', $records[0]);
        self::assertArrayNotHasKey('evidence', $records[0]);
        self::assertStringNotContainsString('controlled-private-note', $json);
        self::assertSame(2, DB::table('security_audit_logs')->where('action', 'incident.export')->count());
        self::assertNotSame('1', DB::table('security_audit_logs')->value('actor'));
        $this->getJson('/security-shield/export?format=html')->assertUnprocessable();
    }

    public function test_export_writer_refuses_byte_exhaustion_instead_of_releasing_a_truncated_document(): void
    {
        $this->login();
        $this->incident('critical', 'sql_injection', 90);
        $stream = tmpfile();
        try {
            $this->expectException(\RuntimeException::class);
            app(IncidentExportWriter::class)->write(DB::table('security_incidents')->cursor(), $stream, 'json', 100, 5);
        } finally {
            fclose($stream);
        }
    }

    public function test_invalid_filter_credentials_are_not_flashed_to_a_native_web_session(): void
    {
        $this->login();
        $secret = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjb250cm9sbGVkIn0.controlledSignature123456';
        $this->get('/security-shield?search='.urlencode($secret))->assertStatus(422)->assertSessionMissing('_old_input');
        self::assertSame(0, DB::table('security_incident_exports')->count());
    }

    public function test_generation_deadline_and_row_limits_prevent_partial_export_publication(): void
    {
        $this->login();
        $this->incident('critical', 'resource', 90);
        $row = DB::table('security_incidents')->first();
        $stream = tmpfile();
        try {
            try {
                app(IncidentExportWriter::class)->write([$row], $stream, 'json', 10, 10000, hrtime(true) / 1e9 - 1);
                self::fail('Expired export deadline accepted.');
            } catch (\RuntimeException) {
                self::assertSame(0, ftell($stream));
            }
            try {
                app(IncidentExportWriter::class)->write([$row, $row], $stream, 'json', 1);
                self::fail('Export row cap exceeded.');
            } catch (\RuntimeException) {
                self::assertSame(0, DB::table('security_audit_logs')->where('action', 'incident.export')->count());
            }
        } finally {
            fclose($stream);
        }
    }

    public function test_multiple_pages_use_bounded_keyset_reads_without_duplicates_or_sort_drift(): void
    {
        $this->login();
        $rows = [];
        for ($index = 0; $index < 61; $index++) {
            $rows[] = ['id' => str_pad((string) $index, 64, '0', STR_PAD_LEFT), 'application_scope' => IncidentScope::application(), 'tenant' => null, 'score' => $index % 7, 'action' => 'monitor', 'status' => 'new', 'occurrences' => 1, 'payload' => json_encode(['application' => config('security.application'), 'rules' => [['rule' => 'fixture.pagination', 'category' => 'resource']]], JSON_THROW_ON_ERROR), 'first_seen' => '2026-01-01 00:00:00', 'last_seen' => '2026-01-01 00:00:00'];
        }
        DB::table('security_incidents')->insert($rows);
        $pages = [];
        DB::listen(function ($event) use (&$pages) {
            $sql = strtolower($event->sql);
            if (str_starts_with($sql, 'select') && str_contains($sql, 'security_incidents') && ! str_contains($sql, 'count(')) {
                $pages[] = $sql;
            }
        });
        $json = $this->get('/security-shield/export?sort=score&direction=asc')->assertOk()->streamedContent();
        $records = json_decode($json, true, 16, JSON_THROW_ON_ERROR);
        usort($rows, static fn ($a, $b) => [$a['score'], $a['id']] <=> [$b['score'], $b['id']]);
        self::assertSame(array_column($rows, 'id'), array_column($records, 'id'));
        self::assertCount(61, array_unique(array_column($records, 'id')));
        self::assertCount(3, $pages);
        foreach ($pages as $sql) {
            self::assertStringContainsString('limit 25', $sql);
        }
        self::assertSame(0, DB::connection()->transactionLevel());
    }

    public function test_failed_snapshot_generation_rolls_back_without_export_audit_or_open_transaction(): void
    {
        $this->login();
        $this->incident('malformed', 'resource', 90);
        DB::table('security_incidents')->update(['payload' => 'null']);
        $this->get('/security-shield/export')->assertStatus(500);
        self::assertSame(0, DB::connection()->transactionLevel());
        self::assertSame(0, DB::table('security_audit_logs')->where('action', 'incident.export')->count());
    }
}
