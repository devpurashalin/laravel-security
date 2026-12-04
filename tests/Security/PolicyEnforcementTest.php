<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\IncidentStore;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;

final class PolicyEnforcementTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        Route::any('/api/items', fn () => 'ok');
    }

    public function test_endpoint_rate_method_and_content_type_policies(): void
    {
        config(['security.mode' => 'protect', 'security.policies' => ['/api/*' => ['rate' => 1, 'methods' => ['POST'], 'content_types' => ['application/json']]]]);
        $this->postJson('/api/items', ['name' => 'x'])->assertOk();
        $this->postJson('/api/items', ['name' => 'x'])->assertStatus(429);
        $this->get('/api/items')->assertForbidden();
        config(['security.policies' => ['/api/*' => ['content_types' => ['application/json']]]]);
        $this->post('/api/items')->assertForbidden();
        config(['security.policies' => ['/api/*' => ['mode' => 'disabled']]]);
        $this->get('/api/items')->assertOk();
    }

    public function test_parameter_pollution_limits_and_unknown_content_type(): void
    {
        config(['security.mode' => 'protect', 'security.incidents.driver' => 'database']);
        $this->get('/api/items?a=1&a=2')->assertOk();
        self::assertStringContainsString('http.pollution', DB::table('security_incidents')->value('payload'));
        config(['security.limits.parameters' => 1]);
        $this->get('/api/items?a=1&b=2')->assertForbidden();
        config(['security.limits.parameters' => 200]);
        $this->call('POST', '/api/items', [], [], [], ['CONTENT_TYPE' => 'application/octet-stream'], 'abc')->assertStatus(429);
    }

    public function test_storage_failure_never_blocks_legitimate_monitor_requests(): void
    {
        $this->app->bind(IncidentStore::class, fn () => new class implements IncidentStore
        {
            public function record(array $incident): void
            {
                throw new \RuntimeException('store unavailable');
            }
        });
        $this->get('/api/items?q=union+select+x')->assertOk();
    }

    public function test_automatic_temporary_block_is_opt_in(): void
    {
        config(['security.mode' => 'protect', 'security.firewall.auto_block' => true, 'security.firewall.violations' => 1]);
        $this->get('/.env')->assertForbidden();
        $this->get('/api/items')->assertForbidden();
    }

    public function test_rotating_unverified_tokens_cannot_bypass_ip_limit(): void
    {
        config(['security.mode' => 'protect', 'security.rate.ip_attempts' => 1]);
        $this->get('/api/items', ['Authorization' => 'Bearer first-unverified'])->assertOk();
        $this->get('/api/items', ['Authorization' => 'Bearer second-unverified'])->assertStatus(429);
    }
}
