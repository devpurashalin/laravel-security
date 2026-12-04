<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\IncidentStore;
use DevpuraShalin\Security\Contracts\RequestPolicyResolver;
use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Jobs\PersistIncident;
use DevpuraShalin\Security\Services\State;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;

final class EnforcementBoundaryTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        Route::get('/.env', fn () => 'must not expose');
        Route::get('/healthy', fn () => 'healthy');
    }

    public function test_tenant_policy_cannot_disable_a_global_protected_resource_control(): void
    {
        config(['security.mode' => 'protect']);
        $this->app->bind(RequestPolicyResolver::class, fn () => new class implements RequestPolicyResolver
        {
            public function resolve(RequestContext $context): array
            {
                return ['mode' => 'disabled', 'methods' => ['GET', 'TRACE'], 'rate' => 100000];
            }
        });
        $this->get('/.env')->assertForbidden();
    }

    public function test_emergency_enforcement_disable_preserves_incident_visibility(): void
    {
        config(['security.mode' => 'protect', 'security.emergency_disable' => true, 'security.incidents.driver' => 'database']);
        $this->get('/.env')->assertOk();
        self::assertSame(1, DB::table('security_incidents')->count());
        self::assertSame('monitor', DB::table('security_incidents')->value('action'));
    }

    public function test_sensitive_resource_stays_protected_when_cache_cannot_be_opened(): void
    {
        config(['security.mode' => 'protect', 'security.cache_store' => 'missing-store']);
        $this->get('/.env')->assertForbidden();
    }

    public function test_queued_retry_does_not_count_an_incident_occurrence_twice(): void
    {
        config(['security.incidents.driver' => 'database']);
        $data = ['id' => str_repeat('a', 32), 'application' => 'test', 'tenant' => null, 'identity' => 'pseudonym', 'path_hash' => 'path-pseudonym', 'correlation' => 'correlation', 'method' => 'GET', 'score' => 90, 'action' => 'monitor', 'rules' => [['rule' => 'test.rule']], 'occurred_at' => gmdate('c')];
        $job = new PersistIncident($data);
        $store = app(IncidentStore::class);
        $job->handle($store);
        $job->handle($store);
        self::assertSame(1, (int) DB::table('security_incidents')->value('occurrences'));
    }

    public function test_retry_with_a_different_payload_does_not_leave_an_empty_aggregate(): void
    {
        config(['security.incidents.driver' => 'database']);
        $data = ['id' => str_repeat('b', 32), 'tenant' => null, 'identity' => 'pseudonym', 'path_hash' => 'pseudonym', 'correlation' => 'correlation', 'score' => 90, 'action' => 'monitor', 'rules' => [['rule' => 'test.rule']], 'occurred_at' => gmdate('c')];
        $store = app(IncidentStore::class);
        $store->record($data);
        $data['score'] = 100;
        $store->record($data);
        self::assertSame(1, DB::table('security_incidents')->count());
        self::assertSame(1, DB::table('security_incident_occurrences')->count());
    }

    public function test_emergency_visibility_also_survives_cache_failure(): void
    {
        config(['security.mode' => 'protect', 'security.cache_store' => 'missing-store', 'security.emergency_disable' => true, 'security.incidents.driver' => 'database']);
        $this->get('/.env')->assertOk();
        self::assertSame(1, DB::table('security_incidents')->count());
    }

    public function test_a_broken_tenant_resolver_fails_closed_in_protect(): void
    {
        config(['security.mode' => 'protect']);
        $this->app->bind(TenantResolver::class, fn () => new class implements TenantResolver
        {
            public function resolve(Request $request): ?string
            {
                throw new \RuntimeException('Resolver unavailable');
            }
        });
        $this->get('/healthy')->assertStatus(503);
    }

    public function test_an_explicit_global_exception_survives_cache_failure(): void
    {
        config(['security.mode' => 'protect', 'security.cache_store' => 'missing-store', 'security.except' => ['/healthy']]);
        $this->get('/healthy')->assertOk();
    }

    public function test_global_disable_and_invalid_mode_state_are_distinct(): void
    {
        config(['security.mode' => 'protect']);
        $state = app(State::class);
        $state->cache()->put($state->key('mode'), 'invalid', 60);
        $this->get('/healthy')->assertStatus(503);
        config(['security.enabled' => false]);
        $this->get('/healthy')->assertOk();
    }
}
