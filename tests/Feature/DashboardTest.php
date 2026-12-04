<?php

namespace DevpuraShalin\Security\Tests\Feature;

use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Foundation\Auth\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;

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
        $u = new User;
        $u->id = 1;
        $this->actingAs($u);
    }

    private function incident(string $id, ?string $tenant = null): void
    {
        DB::table('security_incidents')->insert(['id' => $id, 'tenant' => $tenant, 'score' => 80, 'action' => 'monitor', 'payload' => '{"rule":"<script>alert(1)</script>"}', 'occurrences' => 1, 'status' => 'open', 'first_seen' => now(), 'last_seen' => now()]);
    }

    public function test_authenticated_user_requires_explicit_gate(): void
    {
        $this->login(false);
        $this->get('/security-shield')->assertForbidden();
        $this->get('/security-shield/export')->assertForbidden();
        $this->post('/security-shield/incidents/x', ['status' => 'resolved', 'resolution' => 'test'])->assertForbidden();
    }

    public function test_dashboard_escapes_evidence_and_updates_with_audit(): void
    {
        $this->login(true);
        $this->incident('a');
        $this->get('/security-shield')->assertOk()->assertDontSee('<script>', false)->assertSee('&lt;script&gt;', false);
        $this->post('/security-shield/incidents/a', ['status' => 'resolved', 'resolution' => 'Reviewed'])->assertRedirect();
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
        $this->post('/security-shield/incidents/b', ['status' => 'resolved', 'resolution' => 'No'])->assertNotFound();
        $response = $this->get('/security-shield/export')->assertOk();
        self::assertStringNotContainsString('tenant-b', $response->streamedContent());
    }
}
