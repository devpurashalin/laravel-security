<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\Detector;
use DevpuraShalin\Security\Contracts\RateIdentityResolver;
use DevpuraShalin\Security\Contracts\RateLimiter;
use DevpuraShalin\Security\Contracts\RequestPolicyResolver;
use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Contracts\UserIdentityResolver;
use DevpuraShalin\Security\Data\RateLimitResult;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Engine\Registry;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Firewall\Firewall;
use DevpuraShalin\Security\Middleware\EnforceIdentity;
use DevpuraShalin\Security\Middleware\InspectRequest;
use DevpuraShalin\Security\RateLimiting\RequestRateLimiter;
use DevpuraShalin\Security\Services\State;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;

final class RequestRateLimitTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        Route::get('/items', fn () => 'ok');
        Route::get('/native-throttle', fn () => 'ok')->middleware('throttle:1,1');
        Route::get('/group/one', fn () => 'ok');
        Route::get('/group/two', fn () => 'ok');
    }

    public function test_exhausted_global_budgets_return_429_and_actual_retry_information(): void
    {
        config(['security.mode' => 'protect', 'security.rate.attempts' => 1, 'security.rate.ip_attempts' => 1]);
        $this->get('/items')->assertOk();
        $response = $this->get('/items')->assertStatus(429);
        self::assertGreaterThanOrEqual(1, (int) $response->headers->get('Retry-After'));
        self::assertLessThanOrEqual(60, (int) $response->headers->get('Retry-After'));
    }

    public function test_route_group_budget_uses_a_stable_policy_key_across_paths(): void
    {
        config(['security.mode' => 'protect', 'security.policies' => ['/group/*' => ['rate' => 1, 'window' => 60]]]);
        $this->get('/group/one')->assertOk();
        $this->get('/group/two')->assertStatus(429);
        config(['security.policies' => ['/group/*' => ['rate' => 1, 'window' => 60, 'pagination_max' => 500]]]);
        $this->get('/group/one')->assertStatus(429);
    }

    public function test_monitor_mode_observes_exhaustion_without_blocking(): void
    {
        config(['security.mode' => 'monitor', 'security.rate.attempts' => 1]);
        $this->get('/items')->assertOk();
        $this->get('/items')->assertOk();
    }

    public function test_custom_provider_identity_and_sliding_burst_profile(): void
    {
        config(['security.mode' => 'protect', 'security.rate.profiles' => ['provider' => ['path' => '/items', 'scope' => 'provider', 'windows' => [['algorithm' => 'sliding', 'seconds' => 60, 'limit' => 1]]]]]);
        $this->app->bind(RateIdentityResolver::class, fn () => new class implements RateIdentityResolver
        {
            public function resolve(RequestContext $context, string $scope): ?string
            {
                return 'trusted-provider';
            }
        });
        $this->get('/items')->assertOk();
        $this->get('/items')->assertStatus(429);
    }

    public function test_endpoint_concurrency_permit_is_released_after_success_and_rejection(): void
    {
        config(['security.mode' => 'protect', 'security.policies' => ['/items' => ['concurrency' => 1]]]);
        $this->get('/items')->assertOk();
        $this->get('/items')->assertOk();
        $this->get('/items?q=union+select+password%3B%3Cscript%3E')->assertForbidden();
        $this->get('/items')->assertOk();
    }

    public function test_permits_are_released_when_the_host_throws_without_masking_its_exception(): void
    {
        config(['security.mode' => 'protect', 'security.policies' => ['/items' => ['concurrency' => 1]]]);
        $middleware = app(InspectRequest::class);
        try {
            $middleware->handle(Request::create('/items'), fn () => throw new \RuntimeException('host exception'));
            self::fail('Host exception must propagate.');
        } catch (\RuntimeException $error) {
            self::assertSame('host exception', $error->getMessage());
        }
        $this->get('/items')->assertOk();
    }

    public function test_missing_required_custom_identity_fails_closed(): void
    {
        config(['security.mode' => 'protect', 'security.rate.profiles' => ['custom' => ['path' => '/items', 'scope' => 'unresolved', 'missing' => 'deny', 'windows' => [['algorithm' => 'fixed', 'seconds' => 60, 'limit' => 1]]]]]);
        $this->get('/items')->assertStatus(503);
    }

    public function test_permit_release_attempts_all_leases_even_if_one_backend_call_fails(): void
    {
        $backend = new class implements RateLimiter
        {
            public array $released = [];

            public function consume(string $subject, array $windows, int $concurrency = 0, int $leaseSeconds = 120): RateLimitResult
            {
                return new RateLimitResult(true, 0, 1);
            }

            public function release(array $lease): void
            {
                $this->released[] = $lease;
                if ($lease['owner'] === 'first') {
                    throw new \RuntimeException('release failure');
                }
            }

            public function renew(array $lease, int $seconds): bool
            {
                return false;
            }
        };
        $this->app->instance(RateLimiter::class, $backend);
        try {
            app(RequestRateLimiter::class)->release([['owner' => 'first'], ['owner' => 'second']]);
            self::fail('Release failure must be observable.');
        } catch (ControlUnavailable $error) {
            self::assertSame('rate_permit_release', $error->control);
            self::assertCount(2, $backend->released);
        }
    }

    public function test_trust_cannot_disable_mandatory_global_rate_budgets(): void
    {
        config(['security.mode' => 'protect', 'security.rate.attempts' => 1, 'security.rate.ip_attempts' => 1]);
        app(Firewall::class)->trust('127.0.0.1', true);
        $this->get('/items')->assertOk();
        $this->get('/items')->assertStatus(429);
    }

    public function test_unknown_profile_identity_can_explicitly_skip_optional_limits(): void
    {
        config(['security.rate.profiles' => ['optional' => ['path' => '/items', 'scope' => 'unresolved', 'missing' => 'skip', 'windows' => [['algorithm' => 'fixed', 'seconds' => 60, 'limit' => 1]]]]]);
        $this->get('/items')->assertOk();
        $this->get('/items')->assertOk();
    }

    public function test_invalid_profile_names_fail_closed_in_protect(): void
    {
        config(['security.mode' => 'protect', 'security.rate.profiles' => ['bad profile' => ['scope' => 'ip']]]);
        $this->get('/items')->assertStatus(503);
    }

    public function test_profile_count_is_bounded_before_pattern_matching(): void
    {
        config(['security.mode' => 'protect', 'security.rate.profiles' => array_fill(0, 100, [])]);
        $this->get('/items')->assertStatus(503);
    }

    public function test_additional_windows_cannot_replace_a_required_endpoint_fixed_budget(): void
    {
        config(['security.mode' => 'protect', 'security.policies' => ['/items' => ['rate' => 1, 'window' => 60]]]);
        $this->app->bind(RequestPolicyResolver::class, fn () => new class implements RequestPolicyResolver
        {
            public function resolve(RequestContext $context): array
            {
                return ['rate_windows' => [['algorithm' => 'sliding', 'seconds' => 60, 'limit' => 100]]];
            }
        });
        $this->get('/items')->assertOk();
        $this->get('/items')->assertStatus(429);
    }

    public function test_automatic_restrictions_and_trust_remain_within_the_trusted_tenant(): void
    {
        config(['security.mode' => 'protect', 'security.firewall.auto_block' => true, 'security.firewall.violations' => 1]);
        $this->app->bind(TenantResolver::class, fn () => new class implements TenantResolver
        {
            public function resolve(Request $request): ?string
            {
                return 'tenant-a';
            }
        });
        $this->get('/items?q=union+select+password%3B%3Cscript%3E')->assertForbidden();
        $firewall = app(Firewall::class);
        self::assertTrue($firewall->restricted('ip', '127.0.0.1', 'tenant-a'));
        self::assertFalse($firewall->restricted('ip', '127.0.0.1', 'tenant-b'));
        $firewall->unblock('ip', '127.0.0.1', 'tenant-a');
        $firewall->trust('127.0.0.1', true, 'tenant-a');
        $this->get('/items?q=union+select+password%3B%3Cscript%3E')->assertForbidden();
        self::assertFalse($firewall->restricted('ip', '127.0.0.1', 'tenant-a'));
    }

    public function test_explicitly_disabled_optional_concurrency_is_a_valid_policy(): void
    {
        config(['security.mode' => 'protect', 'security.policies' => ['/items' => ['concurrency' => 0]]]);
        $this->get('/items')->assertOk();
    }

    public function test_malformed_required_rate_policy_cannot_fall_through_failure_open(): void
    {
        config(['security.mode' => 'protect', 'security.failure' => 'open', 'security.rate.profiles' => 'malformed']);
        $this->get('/items')->assertStatus(503);
    }

    public function test_request_policy_resolver_outage_cannot_bypass_required_controls(): void
    {
        config(['security.mode' => 'protect', 'security.failure' => 'open']);
        $this->app->bind(RequestPolicyResolver::class, fn () => new class implements RequestPolicyResolver
        {
            public function resolve(RequestContext $context): array
            {
                throw new \RuntimeException('Policy backend unavailable.');
            }
        });
        $this->get('/items')->assertStatus(503);
    }

    public function test_native_laravel_throttling_and_its_headers_are_preserved(): void
    {
        config(['security.mode' => 'protect']);
        $this->get('/native-throttle')->assertOk()->assertHeader('X-RateLimit-Limit', '1');
        $this->get('/native-throttle')->assertStatus(429)->assertHeader('X-RateLimit-Limit', '1')->assertHeader('Retry-After');
    }

    public function test_runtime_protect_override_survives_required_limiter_failure(): void
    {
        config(['security.mode' => 'monitor', 'security.failure' => 'open', 'security.rate.profiles' => 'malformed']);
        app(State::class)->setMode('protect');
        $this->get('/items')->assertStatus(503);
        config(['security.emergency_disable' => true]);
        $this->get('/items')->assertOk();
    }

    public function test_runtime_protect_override_survives_failure_to_rebuild_fallback_context(): void
    {
        config(['security.mode' => 'monitor', 'security.failure' => 'open']);
        app(State::class)->setMode('protect');
        $this->app->bind(TenantResolver::class, fn () => new class implements TenantResolver
        {
            public function resolve(Request $request): ?string
            {
                throw new \RuntimeException('Trusted tenant resolver unavailable.');
            }
        });
        $this->get('/items')->assertStatus(503);
    }

    private function registerBrokenOptionalDetector(): void
    {
        app(Registry::class)->register(new class implements Detector
        {
            public function inspect(RequestContext $context): iterable
            {
                throw new \RuntimeException('Optional detector unavailable.');
            }
        });
    }

    public function test_optional_detector_failure_does_not_bypass_mandatory_rate_budgets(): void
    {
        config(['security.mode' => 'protect', 'security.failure' => 'open', 'security.rate.attempts' => 1]);
        $this->registerBrokenOptionalDetector();
        $this->get('/items')->assertOk();
        $this->get('/items')->assertStatus(429);
    }

    public function test_optional_detector_failure_does_not_discard_existing_findings(): void
    {
        config(['security.mode' => 'protect', 'security.failure' => 'open']);
        $this->registerBrokenOptionalDetector();
        $this->get('/items?q=union+select+password%3B%3Cscript%3E')->assertForbidden();
    }

    public function test_required_protocol_detector_failure_cannot_be_treated_as_optional(): void
    {
        config(['security.mode' => 'protect', 'security.failure' => 'open', 'security.limits.json_depth' => 0]);
        $this->postJson('/items', ['field' => 'value'])->assertStatus(503);
    }

    public function test_published_path_protect_survives_missing_tenant_context_under_monitor_default(): void
    {
        config(['security.mode' => 'monitor', 'security.failure' => 'open', 'security.incidents.driver' => 'database', 'security.policies' => ['/items' => ['mode' => 'protect'], '/.env' => ['mode' => 'protect']]]);
        $this->app->bind(TenantResolver::class, fn () => new class implements TenantResolver
        {
            public function resolve(Request $request): ?string
            {
                throw new \RuntimeException('Tenant resolver unavailable.');
            }
        });
        $this->get('/items')->assertStatus(503);
        $this->get('/.env')->assertForbidden();
        $payload = json_decode(DB::table('security_incidents')->value('payload'), true, 32, JSON_THROW_ON_ERROR);
        self::assertTrue($payload['explanation']['context_unavailable']);
        self::assertNull($payload['tenant']);
    }

    public function test_published_path_protect_survives_an_unavailable_host_user_resolver(): void
    {
        config(['security.mode' => 'monitor', 'security.failure' => 'open', 'security.policies' => ['/items' => ['mode' => 'protect']]]);
        $request = Request::create('/items');
        $this->app->bind(UserIdentityResolver::class, fn () => new class implements UserIdentityResolver
        {
            public function resolve(Request $request): ?string
            {
                throw new \RuntimeException('Host identity unavailable.');
            }
        });
        $response = app(EnforceIdentity::class)->handle($request, fn () => response('must not execute'));
        self::assertSame(503, $response->getStatusCode());
    }

    public function test_invalid_transport_identity_cannot_bypass_required_controls(): void
    {
        config(['security.mode' => 'protect', 'security.failure' => 'open']);
        $request = Request::create('/items', server: ['REMOTE_ADDR' => 'invalid-transport-address']);
        $response = app(InspectRequest::class)->handle($request, fn () => response('must not execute'));
        self::assertSame(503, $response->getStatusCode());
    }

    public function test_disabled_request_limiter_does_not_construct_an_unavailable_optional_backend(): void
    {
        config(['security.mode' => 'protect', 'security.rate.enabled' => false]);
        $this->app->bind(RateLimiter::class, fn () => throw new \RuntimeException('Backend must not be constructed.'));
        $this->get('/items')->assertOk();
    }
}
