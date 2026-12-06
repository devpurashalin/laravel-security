<?php

namespace DevpuraShalin\Security\Tests\Feature;

use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Services\IncidentScope;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Foundation\Auth\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Schema;

final class DashboardTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('security.dashboard.enabled', true);
    }

    private function login(bool $allowed): void
    {
        Gate::define('viewSecurityShield', fn ($user) => $allowed);
        Gate::define('manageSecurityIncidents', fn ($user) => $allowed);
        Gate::define('exportSecurityIncidents', fn ($user) => $allowed);
        $u = new User;
        $u->id = 1;
        $this->actingAs($u);
    }

    private function incident(string $id, ?string $tenant = null): void
    {
        DB::table('security_incidents')->insert(['id' => $id, 'application_scope' => IncidentScope::application(), 'tenant' => $tenant, 'score' => 80, 'action' => 'monitor', 'payload' => '{"rule":"<script>alert(1)</script>"}', 'occurrences' => 1, 'status' => 'open', 'first_seen' => now(), 'last_seen' => now()]);
    }

    public function test_authenticated_user_requires_explicit_gate(): void
    {
        $this->login(false);
        $this->get('/security-shield')->assertForbidden();
        $this->get('/security-shield/export')->assertForbidden();
        $this->post('/security-shield/incidents/x', ['revision' => 0, 'status' => 'resolved', 'resolution' => 'test'])->assertForbidden();
    }

    public function test_dashboard_escapes_evidence_and_updates_with_audit(): void
    {
        $this->login(true);
        $this->incident('a');
        $this->get('/security-shield')->assertOk()->assertDontSee('<script>', false)->assertSee('&lt;script&gt;', false);
        $this->post('/security-shield/incidents/a', ['revision' => 0, 'status' => 'resolved', 'resolution' => 'Reviewed'])->assertRedirect();
        self::assertSame('resolved', DB::table('security_incidents')->value('status'));
        self::assertSame(1, DB::table('security_audit_logs')->count());
    }

    public function test_trusted_tenant_scopes_read_write_export(): void
    {
        $this->login(true);
        $this->app->bind(TenantResolver::class, fn () => new class implements TenantResolver
        {
            public function resolve(Request $request): ?string
            {
                return 'tenant-a';
            }
        });
        $this->incident('a', 'tenant-a');
        $this->incident('b', 'tenant-b');
        $this->get('/security-shield')->assertOk()->assertSee('/incidents/a', false)->assertDontSee('/incidents/b', false);
        $this->post('/security-shield/incidents/b', ['revision' => 0, 'status' => 'resolved', 'resolution' => 'No'])->assertNotFound();
        $response = $this->get('/security-shield/export')->assertOk();
        self::assertStringNotContainsString('tenant-b', $response->streamedContent());
    }

    public function test_other_applications_and_unassigned_legacy_rows_are_inaccessible(): void
    {
        $this->login(true);
        $this->incident('owned');
        $this->incident('foreign');
        $this->incident('legacy');
        DB::table('security_incidents')->where('id', 'foreign')->update(['application_scope' => IncidentScope::application('another-application')]);
        DB::table('security_incidents')->where('id', 'legacy')->update(['application_scope' => null]);
        $this->get('/security-shield')->assertOk()->assertSee('/incidents/owned', false)->assertDontSee('/incidents/foreign', false)->assertDontSee('/incidents/legacy', false);
        foreach (['foreign', 'legacy'] as $id) {
            $this->post('/security-shield/incidents/'.$id, ['revision' => 0, 'status' => 'resolved', 'resolution' => 'Unauthorized'])->assertNotFound();
        }
        $export = $this->get('/security-shield/export')->assertOk()->streamedContent();
        self::assertStringNotContainsString('foreign', $export);
        self::assertStringNotContainsString('legacy', $export);
    }

    public function test_view_permission_does_not_grant_mutation_or_export(): void
    {
        $this->login(true);
        Gate::define('manageSecurityIncidents', fn ($user) => false);
        Gate::define('exportSecurityIncidents', fn ($user) => false);
        $this->incident('a');
        $this->get('/security-shield')->assertOk()->assertDontSee('Save review')->assertDontSee('Export JSON');
        $this->get('/security-shield/export')->assertForbidden();
        $this->post('/security-shield/incidents/a', ['revision' => 0, 'status' => 'resolved', 'resolution' => 'Denied'])->assertForbidden();
        self::assertSame('open', DB::table('security_incidents')->value('status'));
    }

    public function test_lifecycle_is_revision_checked_and_records_redacted_history_atomically(): void
    {
        $this->login(true);
        $this->incident('a');
        foreach (['under_review', 'confirmed', 'resolved', 'archived', 'under_review'] as $revision => $status) {
            $this->post('/security-shield/incidents/a', ['revision' => $revision, 'status' => $status, 'resolution' => 'password="controlled-private-note"'])->assertRedirect();
            self::assertSame($status, DB::table('security_incidents')->value('status'));
        }
        $this->post('/security-shield/incidents/a', ['revision' => 0, 'status' => 'resolved', 'resolution' => 'Stale'])->assertStatus(409);
        self::assertSame(5, DB::table('security_incident_history')->count());
        self::assertSame(5, DB::table('security_audit_logs')->count());
        self::assertSame(5, (int) DB::table('security_incidents')->value('revision'));
        self::assertStringNotContainsString('controlled-private-note', DB::table('security_incidents')->value('resolution'));
        self::assertStringNotContainsString('controlled-private-note', json_encode(DB::table('security_incident_history')->get(), JSON_THROW_ON_ERROR));
        self::assertNotSame('1', DB::table('security_audit_logs')->value('actor'));
    }

    public function test_assignment_requires_a_separate_host_policy_and_rejects_foreign_targets(): void
    {
        $this->login(true);
        $this->incident('a');
        Gate::define('assignSecurityIncidents', fn ($user, $target) => $target === 'trusted-admin');
        $this->post('/security-shield/incidents/a', ['revision' => 0, 'status' => 'under_review', 'resolution' => 'Review', 'assignee' => 'foreign-admin'])->assertForbidden();
        self::assertNull(DB::table('security_incidents')->value('assignee'));
        $this->post('/security-shield/incidents/a', ['revision' => 0, 'status' => 'under_review', 'resolution' => 'Review', 'assignee' => 'trusted-admin'])->assertRedirect();
        self::assertSame('trusted-admin', DB::table('security_incidents')->value('assignee'));
    }

    public function test_audit_failure_rolls_back_review_and_history(): void
    {
        $this->login(true);
        $this->incident('a');
        Schema::drop('security_audit_logs');
        $this->post('/security-shield/incidents/a', ['revision' => 0, 'status' => 'resolved', 'resolution' => 'Review'])->assertStatus(500);
        self::assertSame('open', DB::table('security_incidents')->value('status'));
        self::assertSame(0, (int) DB::table('security_incidents')->value('revision'));
        self::assertSame(0, DB::table('security_incident_history')->count());
    }

    public function test_invalid_review_does_not_flash_raw_secret_annotations_into_the_session(): void
    {
        $this->login(true);
        $this->incident('a');
        $this->post('/security-shield/incidents/a', ['revision' => 'invalid', 'status' => 'resolved', 'resolution' => 'password="controlled-private-note"'])->assertStatus(422)->assertSessionMissing('_old_input');
        self::assertSame('open', DB::table('security_incidents')->value('status'));
        self::assertSame(0, DB::table('security_incident_history')->count());
    }
}
