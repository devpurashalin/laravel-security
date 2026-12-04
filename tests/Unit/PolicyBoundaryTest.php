<?php

namespace DevpuraShalin\Security\Tests\Unit;

use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Services\PolicyBoundary;
use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Services\State;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Http\Request;

final class PolicyBoundaryTest extends TestCase
{
    private function context(?string $tenant = null, string $user = '1'): RequestContext
    {
        $request = Request::create('/api/orders');
        $request->setUserResolver(fn () => new class($user)
        {
            public function __construct(private string $id) {}

            public function getAuthIdentifier(): string
            {
                return $this->id;
            }
        });
        $resolver = new class($tenant) implements TenantResolver
        {
            public function __construct(private ?string $tenant) {}

            public function resolve(Request $request): ?string
            {
                return $this->tenant;
            }
        };

        return RequestContext::from($request, $resolver, app(Redactor::class));
    }

    public function test_global_policy_constraints_cannot_be_relaxed_by_tenant_overrides(): void
    {
        config(['security.policies' => ['/api/*' => ['mode' => 'protect', 'methods' => ['POST'], 'content_types' => ['application/json'], 'required_json' => ['items'], 'rate' => 5, 'window' => 300, 'pagination_max' => 50, 'max_bytes' => 500, 'thresholds' => ['block' => 70]]]]);
        $policy = app(PolicyBoundary::class)->constrain($this->context(), ['mode' => 'disabled', 'methods' => ['GET', 'POST'], 'content_types' => ['text/plain', 'application/json'], 'required_json' => ['currency'], 'rate' => 100, 'window' => 1, 'pagination_max' => 500, 'max_bytes' => 5000, 'thresholds' => ['block' => 100]], 'protect');
        self::assertSame('protect', $policy['mode']);
        self::assertSame(['POST'], $policy['methods']);
        self::assertSame(['application/json'], $policy['content_types']);
        self::assertSame(['items', 'currency'], $policy['required_json']);
        self::assertSame(5, $policy['rate']);
        self::assertSame(300, $policy['window']);
        self::assertSame(50, $policy['pagination_max']);
        self::assertSame(500, $policy['max_bytes']);
        self::assertSame(70, $policy['thresholds']['block']);
    }

    public function test_stricter_tenant_mode_is_allowed_and_invalid_mode_fails(): void
    {
        self::assertSame('strict', app(PolicyBoundary::class)->constrain($this->context(), ['mode' => 'strict'], 'monitor')['mode']);
        $this->expectException(ControlUnavailable::class);
        app(PolicyBoundary::class)->constrain($this->context(), ['mode' => 'invalid'], 'protect');
    }

    public function test_identity_tuples_cannot_collide_across_tenants(): void
    {
        self::assertNotSame($this->context('a', 'x|user:y')->identity, $this->context('a|user:x', 'y')->identity);
        self::assertNotSame($this->context(null)->identity, $this->context('')->identity);
    }

    public function test_oversized_trusted_tenant_identifiers_are_rejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->context(str_repeat('x', 256));
    }

    public function test_counter_storage_outage_is_a_mandatory_control_failure(): void
    {
        config(['security.cache_store' => 'missing-store']);
        try {
            app(State::class)->hit('test-identity', 60);
            self::fail('Counter outage must be surfaced');
        } catch (ControlUnavailable $error) {
            self::assertSame('cache', $error->control);
        }
    }

    public function test_tenant_window_and_concurrency_overrides_cannot_weaken_global_endpoint_limits(): void
    {
        config(['security.policies' => ['/api/*' => ['concurrency' => 1, 'rate_windows' => [['algorithm' => 'sliding', 'seconds' => 60, 'limit' => 5]]]]]);
        $settings = app(PolicyBoundary::class)->constrain($this->context(), ['concurrency' => 100, 'rate_windows' => [['algorithm' => 'sliding', 'seconds' => 60, 'limit' => 500], ['algorithm' => 'fixed', 'seconds' => 1, 'limit' => 2]]], 'protect');
        self::assertSame(1, $settings['concurrency']);
        self::assertSame([['algorithm' => 'sliding', 'seconds' => 60, 'limit' => 5], ['algorithm' => 'fixed', 'seconds' => 1, 'limit' => 2]], $settings['rate_windows']);
        self::assertSame('/api/*', $settings['_security_endpoint']);
        $disabled = app(PolicyBoundary::class)->constrain($this->context(), ['concurrency' => 0, 'lease_seconds' => 1], 'protect');
        self::assertSame(1, $disabled['concurrency']);
        self::assertSame(120, $disabled['lease_seconds']);
    }
}
