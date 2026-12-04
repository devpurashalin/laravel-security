<?php

namespace DevpuraShalin\Security\Tests\Unit;

use DevpuraShalin\Security\Contracts\RateClock;
use DevpuraShalin\Security\Contracts\RateLimiter;
use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\RateLimiting\DefaultRateIdentityResolver;
use DevpuraShalin\Security\RateLimiting\WindowCalculator;
use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Services\State;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\Repository;
use Illuminate\Http\Request;
use Illuminate\Session\ArraySessionHandler;
use Illuminate\Session\Store;

final class RateBudgetTest extends TestCase
{
    public function test_fixed_window_boundaries_and_remaining_budget(): void
    {
        $calculator = new WindowCalculator;
        $windows = [['algorithm' => 'fixed', 'seconds' => 10, 'limit' => 2]];
        $first = $calculator->consume([], 1000, $windows, 0, 1000, 'one', 10);
        self::assertTrue($first['allowed']);
        self::assertSame(1, $first['remaining']);
        $second = $calculator->consume($first['state'], 2000, $windows, 0, 1000, 'two', 10);
        self::assertTrue($second['allowed']);
        self::assertSame(0, $second['remaining']);
        $denied = $calculator->consume($second['state'], 9000, $windows, 0, 1000, 'three', 10);
        self::assertFalse($denied['allowed']);
        self::assertSame(1, $denied['retry_after']);
        self::assertTrue($calculator->consume($denied['state'], 10000, $windows, 0, 1000, 'four', 10)['allowed']);
    }

    public function test_sliding_window_does_not_reset_on_the_fixed_boundary(): void
    {
        $calculator = new WindowCalculator;
        $windows = [['algorithm' => 'sliding', 'seconds' => 10, 'limit' => 2]];
        $first = $calculator->consume([], 1000, $windows, 0, 1000, 'one', 10);
        $second = $calculator->consume($first['state'], 2000, $windows, 0, 1000, 'two', 10);
        $denied = $calculator->consume($second['state'], 10000, $windows, 0, 1000, 'three', 10);
        self::assertFalse($denied['allowed']);
        self::assertSame(1, $denied['retry_after']);
        self::assertTrue($calculator->consume($denied['state'], 11000, $windows, 0, 1000, 'four', 10)['allowed']);
    }

    public function test_multiple_windows_apply_atomically_and_denials_do_not_consume_other_budgets(): void
    {
        $calculator = new WindowCalculator;
        $windows = [['algorithm' => 'fixed', 'seconds' => 10, 'limit' => 1], ['algorithm' => 'sliding', 'seconds' => 60, 'limit' => 2]];
        $first = $calculator->consume([], 1000, $windows, 0, 1000, 'one', 10);
        $denied = $calculator->consume($first['state'], 2000, $windows, 0, 1000, 'two', 10);
        self::assertFalse($denied['allowed']);
        self::assertCount(1, $denied['state']['events']);
        $second = $calculator->consume($denied['state'], 10000, $windows, 0, 1000, 'three', 10);
        self::assertTrue($second['allowed']);
        $third = $calculator->consume($second['state'], 20000, $windows, 0, 1000, 'four', 10);
        self::assertFalse($third['allowed']);
        self::assertSame(41, $third['retry_after']);
    }

    public function test_crashed_worker_permit_expires_without_a_release(): void
    {
        $calculator = new WindowCalculator;
        $first = $calculator->consume([], 1000, [], 1, 2000, 'one', 10);
        $denied = $calculator->consume($first['state'], 2000, [], 1, 2000, 'two', 10);
        self::assertFalse($denied['allowed']);
        self::assertSame(1, $denied['retry_after']);
        $recovered = $calculator->consume($denied['state'], 3000, [], 1, 2000, 'three', 10);
        self::assertTrue($recovered['allowed']);
        self::assertArrayNotHasKey('one', $recovered['state']['permits']);
    }

    public function test_cache_backed_budget_and_owner_checked_permit_release(): void
    {
        $limiter = app(RateLimiter::class);
        $first = $limiter->consume('subject', [], 1);
        self::assertTrue($first->allowed);
        $wrong = array_replace($first->lease, ['owner' => str_repeat('0', 32)]);
        $limiter->release($wrong);
        self::assertFalse($limiter->consume('subject', [], 1)->allowed);
        self::assertTrue($limiter->renew($first->lease, 120));
        $limiter->release($first->lease);
        self::assertFalse($limiter->renew($first->lease, 120));
        self::assertTrue($limiter->consume('subject', [], 1)->allowed);
    }

    public function test_cache_backed_sliding_limit_and_tenant_subject_isolation(): void
    {
        $limiter = app(RateLimiter::class);
        $windows = [['algorithm' => 'sliding', 'seconds' => 60, 'limit' => 1]];
        self::assertTrue($limiter->consume('tenant-a:user-1', $windows)->allowed);
        self::assertFalse($limiter->consume('tenant-a:user-1', $windows)->allowed);
        self::assertTrue($limiter->consume('tenant-b:user-1', $windows)->allowed);
    }

    public function test_invalid_budget_does_not_create_state(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        app(RateLimiter::class)->consume('subject', [['algorithm' => 'sliding', 'seconds' => 60, 'limit' => 2000]]);
    }

    public function test_cache_subject_admission_is_bounded_and_application_scoped(): void
    {
        config(['security.rate.subjects_per_shard' => 1]);
        $limiter = app(RateLimiter::class);
        $allowed = 0;
        $rejected = 0;
        for ($index = 0; $index < 100; $index++) {
            $result = $limiter->consume('subject-'.$index, [['algorithm' => 'fixed', 'seconds' => 60, 'limit' => 1]]);
            if ($result->allowed) {
                $allowed++;
            } else {
                self::assertSame('capacity', $result->reason);
                $rejected++;
            }
        }
        self::assertLessThanOrEqual(64, $allowed);
        self::assertGreaterThan(0, $rejected);
        config(['security.application' => 'other-application']);
        self::assertTrue($limiter->consume('subject-0', [['algorithm' => 'fixed', 'seconds' => 60, 'limit' => 1]])->allowed);
    }

    public function test_cache_write_rejections_surface_control_failures(): void
    {
        $store = new class extends ArrayStore
        {
            public bool $reject = false;

            public function put($key, $value, $seconds)
            {
                return $this->reject ? false : parent::put($key, $value, $seconds);
            }
        };
        app('cache')->extend('controlled', fn () => new Repository($store));
        config(['cache.stores.controlled' => ['driver' => 'controlled'], 'security.cache_store' => 'controlled']);
        $limiter = app(RateLimiter::class);
        $permit = $limiter->consume('subject', [], 1);
        $store->reject = true;
        foreach (['consume', 'renew', 'release', 'counter'] as $operation) {
            try {
                match ($operation) {
                    'consume' => $limiter->consume('another', [['algorithm' => 'fixed', 'seconds' => 60, 'limit' => 1]]),
                    'renew' => $limiter->renew($permit->lease, 120),
                    'release' => $limiter->release($permit->lease),
                    'counter' => app(State::class)->hit('metric:inspected', 86400),
                };
                self::fail('Rejected writes cannot report success.');
            } catch (ControlUnavailable $error) {
                self::assertSame($operation === 'counter' ? 'cache' : 'rate_limit', $error->control);
            }
        }
    }

    public function test_default_identity_resolution_uses_only_available_trusted_context(): void
    {
        $request = Request::create('/items');
        $request->headers->set('Authorization', 'Bearer private-test-token');
        $request->setUserResolver(fn () => new class
        {
            public function getAuthIdentifier(): int
            {
                return 42;
            }
        });
        $session = new Store('shield-test', new ArraySessionHandler(60));
        $request->setLaravelSession($session);
        $context = RequestContext::from($request, app(TenantResolver::class), app(Redactor::class));
        $resolver = new DefaultRateIdentityResolver;
        self::assertSame('global', $resolver->resolve($context, 'global'));
        self::assertSame($context->ip, $resolver->resolve($context, 'ip'));
        self::assertSame($context->identity, $resolver->resolve($context, 'identity'));
        self::assertNull($resolver->resolve($context, 'tenant'));
        self::assertSame('42', $resolver->resolve($context, 'user'));
        self::assertNotSame('private-test-token', $resolver->resolve($context, 'token'));
        self::assertNull($resolver->resolve($context, 'session'));
        self::assertFalse($session->isStarted());
        $session->start();
        self::assertNotSame($session->getId(), $resolver->resolve($context, 'session'));
        self::assertNotNull($resolver->resolve($context, 'session'));
        self::assertNull($resolver->resolve($context, 'unknown'));
    }

    public function test_invalid_permit_cannot_target_an_arbitrary_cache_key(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        app(RateLimiter::class)->release(['id' => '../../other-key', 'shard' => 0, 'owner' => 'invalid']);
    }

    public function test_invalid_renewal_lifetime_is_rejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        app(RateLimiter::class)->renew([], 0);
    }

    public function test_invalid_capacity_cannot_disable_the_bound(): void
    {
        config(['security.rate.subjects_per_shard' => 0]);
        $this->expectException(\InvalidArgumentException::class);
        app(RateLimiter::class)->consume('subject', [['algorithm' => 'fixed', 'seconds' => 60, 'limit' => 1]]);
    }

    public function test_clock_rollback_cannot_replenish_an_active_fixed_budget(): void
    {
        $calculator = new WindowCalculator;
        $windows = [['algorithm' => 'fixed', 'seconds' => 10, 'limit' => 1]];
        $first = $calculator->consume([], 11000, $windows, 0, 1000, 'one', 10);
        $backward = $calculator->consume($first['state'], 1000, $windows, 0, 1000, 'two', 10);
        self::assertFalse($backward['allowed']);
        self::assertSame(9, $backward['retry_after']);
    }

    public function test_dynamic_behaviour_counters_share_bounded_admission_while_metrics_remain_available(): void
    {
        config(['security.rate.subjects_per_shard' => 1]);
        $state = app(State::class);
        $admitted = 0;
        $rejected = 0;
        for ($index = 0; $index < 100; $index++) {
            try {
                self::assertSame(1, $state->hit('behaviour-identity-'.$index, 60));
                $admitted++;
            } catch (ControlUnavailable $error) {
                self::assertSame('cache', $error->control);
                self::assertInstanceOf(ControlUnavailable::class, $error->getPrevious());
                self::assertSame('counter_capacity', $error->getPrevious()->control);
                $rejected++;
            }
        }
        self::assertLessThanOrEqual(64, $admitted);
        self::assertGreaterThan(0, $rejected);
        self::assertSame(1, $state->hit('metric:inspected', 86400));
        self::assertSame(2, $state->hit('metric:inspected', 86400));
    }

    public function test_window_and_concurrency_denials_are_atomic_and_release_does_not_refund_quota(): void
    {
        $limiter = app(RateLimiter::class);
        $windows = [['algorithm' => 'sliding', 'seconds' => 60, 'limit' => 2]];
        $first = $limiter->consume('combined-window-permit', $windows, 1);
        self::assertTrue($first->allowed);
        self::assertFalse($limiter->consume('combined-window-permit', $windows, 1)->allowed);
        $limiter->release($first->lease);
        $second = $limiter->consume('combined-window-permit', $windows, 1);
        self::assertTrue($second->allowed);
        $limiter->release($second->lease);
        $exhausted = $limiter->consume('combined-window-permit', $windows, 1);
        self::assertFalse($exhausted->allowed);
        self::assertGreaterThanOrEqual(1, $exhausted->retryAfter);
        self::assertLessThanOrEqual(60, $exhausted->retryAfter);
    }

    public function test_cache_admission_expiry_cannot_move_backwards_with_the_clock(): void
    {
        $clock = new class implements RateClock
        {
            public int $now = 11000;

            public function milliseconds(): int
            {
                return $this->now;
            }
        };
        $this->app->instance(RateClock::class, $clock);
        $limiter = app(RateLimiter::class);
        $windows = [['algorithm' => 'fixed', 'seconds' => 10, 'limit' => 1]];
        self::assertTrue($limiter->consume('clock-subject', $windows)->allowed);
        $clock->now = 1000;
        self::assertFalse($limiter->consume('clock-subject', $windows)->allowed);
        $clock->now = 13000;
        self::assertFalse($limiter->consume('clock-subject', $windows)->allowed);
        $clock->now = 20000;
        self::assertTrue($limiter->consume('clock-subject', $windows)->allowed);
    }

    public function test_observed_expired_permit_cannot_be_resurrected_after_clock_rollback(): void
    {
        $clock = new class implements RateClock
        {
            public int $now = 11000;

            public function milliseconds(): int
            {
                return $this->now;
            }
        };
        $this->app->instance(RateClock::class, $clock);
        $limiter = app(RateLimiter::class);
        $permit = $limiter->consume('expired-permit', [], 1, 2);
        $clock->now = 14000;
        self::assertFalse($limiter->renew($permit->lease, 2));
        $clock->now = 1000;
        self::assertFalse($limiter->renew($permit->lease, 2));
        self::assertTrue($limiter->consume('expired-permit', [], 1, 2)->allowed);
    }
}
