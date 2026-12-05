<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\FirewallStore;
use DevpuraShalin\Security\Contracts\RequestPolicyResolver;
use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Firewall\Firewall;
use DevpuraShalin\Security\Middleware\EnforceIdentity;
use DevpuraShalin\Security\Services\ApplicationReporter;
use DevpuraShalin\Security\Services\CredentialFingerprints;
use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Services\State;
use DevpuraShalin\Security\Tests\Fixtures\BasicIdentityController;
use DevpuraShalin\Security\Tests\Fixtures\IdentityController;
use DevpuraShalin\Security\Tests\Fixtures\IdentityUserProvider;
use DevpuraShalin\Security\Tests\Fixtures\ReportBeforeAuthentication;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Auth\GenericUser;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;

final class AuthenticatedIdentityTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('auth.guards.fixture', ['driver' => 'fixture']);
        $app['config']->set('session.driver', 'array');
        $app['config']->set('auth.guards.basicfixture', ['driver' => 'session', 'provider' => 'fixtureUsers']);
        $app['config']->set('auth.providers.fixtureUsers', ['driver' => 'fixtureUsers']);
    }

    protected function defineRoutes($router): void
    {
        Auth::provider('fixtureUsers', fn () => new IdentityUserProvider);
        Route::get('/identity/basic', BasicIdentityController::class)->middleware('web');
        Auth::viaRequest('fixture', static fn (Request $request) => match ($request->header('X-Fixture-Credential')) {
            'one' => new GenericUser(['id' => 1, 'tenant' => 'a']),
            'two' => new GenericUser(['id' => 2, 'tenant' => 'b']),
            default => null,
        });
        Route::get('/identity/controller', IdentityController::class);
        Route::get('/identity/report-before', fn () => 'host response')->middleware([ReportBeforeAuthentication::class, 'auth:fixture']);
        Route::get('/identity/user', fn () => 'controller executed')->middleware('auth:fixture');
        Route::get('/identity/session', fn (Request $request) => response()->json(['fingerprint' => app(CredentialFingerprints::class)->session($request)]))->middleware('web');
        Route::get('/identity/report', function (Request $request) {
            app(ApplicationReporter::class)->report($request, new Finding('application.observed', 'authorization_signal', 100, 1, 'application', true));

            return 'host response';
        });
        Route::post('/identity/login', fn () => 'login fixture');
        Route::get('/identity/forbidden', fn () => response('denied', 403));
        Route::get('/identity/csrf', fn () => response('expired csrf fixture', 419));
        Route::get('/identity/healthy', fn () => 'ok');
    }

    private function asCredential(string $credential, string $path = '/identity/user')
    {
        // Testbench reuses an application between HTTP calls; model the native per-request
        // auth lifecycle explicitly. This is not an Octane qualification fixture.
        Auth::forgetGuards();
        Auth::shouldUse('web');

        return $this->withHeader('X-Fixture-Credential', $credential)->getJson($path);
    }

    public function test_user_restrictions_are_checked_after_native_route_authentication(): void
    {
        config(['security.mode' => 'protect']);
        app(Firewall::class)->block('user', '1', 120);
        $this->asCredential('one')->assertForbidden();
        $this->asCredential('two')->assertOk();
        $this->asCredential('invalid')->assertUnauthorized();
    }

    public function test_authenticated_user_profiles_enforce_after_guard_selection(): void
    {
        config(['security.mode' => 'protect', 'security.rate.profiles' => ['user' => ['path' => '/identity/user', 'scope' => 'user', 'missing' => 'deny', 'windows' => [['algorithm' => 'sliding', 'seconds' => 60, 'limit' => 1]]]]]);
        $this->asCredential('one')->assertOk();
        $this->asCredential('one')->assertStatus(429);
        $this->asCredential('two')->assertOk();
    }

    public function test_global_ip_budget_is_not_counted_twice_across_phases(): void
    {
        config(['security.mode' => 'protect', 'security.rate.ip_attempts' => 1, 'security.rate.attempts' => 10]);
        $this->asCredential('one')->assertOk();
    }

    public function test_token_fingerprint_restrictions_do_not_depend_on_the_selected_user_guard(): void
    {
        config(['security.mode' => 'protect']);
        $token = str_repeat('jwt-fixture-', 60);
        $request = Request::create('/identity/user');
        $request->headers->set('Authorization', 'Bearer '.$token);
        $fingerprint = app(CredentialFingerprints::class)->token($request);
        app(Firewall::class)->block('token', $fingerprint, 120);
        $this->withToken($token)->asCredential('one')->assertForbidden();
        $this->withToken('another-token')->asCredential('one')->assertOk();
    }

    public function test_session_restriction_is_enforced_after_native_session_start(): void
    {
        config(['security.mode' => 'protect']);
        $first = $this->getJson('/identity/session')->assertOk();
        $fingerprint = $first->json('fingerprint');
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/D', $fingerprint);
        $cookieName = config('session.cookie');
        $cookie = $first->getCookie($cookieName, false);
        self::assertNotNull($cookie);
        app(Firewall::class)->block('session', $fingerprint, 120);
        $this->withUnencryptedCookie($cookieName, $cookie->getValue())->withCredentials()->getJson('/identity/session')->assertForbidden();
    }

    public function test_tenant_limits_use_the_trusted_context_available_after_authentication(): void
    {
        config(['security.mode' => 'protect', 'security.rate.profiles' => ['tenant' => ['path' => '/identity/user', 'phase' => 'authenticated', 'scope' => 'tenant', 'missing' => 'deny', 'windows' => [['algorithm' => 'sliding', 'seconds' => 60, 'limit' => 1]]]]]);
        $this->app->bind(TenantResolver::class, fn () => new class implements TenantResolver
        {
            public function resolve(Request $request): ?string
            {
                return $request->attributes->get('_shield_identity_inspected') ? $request->user()?->tenant : null;
            }
        });
        $this->asCredential('one')->assertOk();
        $this->asCredential('one')->assertStatus(429);
        $this->asCredential('two')->assertOk();
    }

    public function test_method_scoped_authentication_endpoint_profile(): void
    {
        config(['security.mode' => 'protect', 'security.rate.profiles' => ['login' => ['path' => '/identity/login', 'methods' => ['POST'], 'scope' => 'ip', 'windows' => [['algorithm' => 'sliding', 'seconds' => 60, 'limit' => 1]]]]]);
        $this->postJson('/identity/login')->assertOk();
        $this->postJson('/identity/login')->assertStatus(429);
        $this->get('/identity/login')->assertStatus(405);
    }

    public function test_report_only_signals_keep_the_real_host_response_and_share_one_occurrence(): void
    {
        config(['security.mode' => 'protect', 'security.incidents.driver' => 'database']);
        $this->get('/identity/report')->assertOk();
        self::assertSame(1, DB::table('security_incident_occurrences')->count());
        $data = json_decode(DB::table('security_incidents')->value('payload'), true, 32, JSON_THROW_ON_ERROR);
        self::assertSame('monitor', $data['action']);
        self::assertSame('block', $data['explanation']['recommended_action']);
        self::assertSame(200, $data['explanation']['response_status']);
        self::assertFalse($data['explanation']['enforced']);
    }

    public function test_standalone_reporting_does_not_claim_an_enforcement_action(): void
    {
        config(['security.mode' => 'protect', 'security.incidents.driver' => 'database']);
        app(ApplicationReporter::class)->report(Request::create('/outside'), new Finding('application.observed', 'authorization_signal', 100, 1, 'application', true));
        $data = json_decode(DB::table('security_incidents')->value('payload'), true, 32, JSON_THROW_ON_ERROR);
        self::assertSame('monitor', $data['action']);
        self::assertSame('block', $data['explanation']['recommended_action']);
        self::assertFalse($data['explanation']['enforced']);
    }

    public function test_context_correlation_is_stable_only_within_the_same_request(): void
    {
        $request = Request::create('/identity/healthy');
        $resolver = app(TenantResolver::class);
        $redactor = app(Redactor::class);
        $first = RequestContext::from($request, $resolver, $redactor, false);
        $late = RequestContext::from($request, $resolver, $redactor);
        self::assertSame($first->correlation, $late->correlation);
        self::assertNotSame($first->correlation, RequestContext::from(Request::create('/identity/healthy'), $resolver, $redactor)->correlation);
        self::assertFalse($first->afterAuthentication);
    }

    public function test_route_middleware_does_not_accumulate_during_repeated_requests(): void
    {
        $this->get('/identity/healthy')->assertOk();
        $route = app('router')->getRoutes()->match(Request::create('/identity/healthy'));
        $before = count($route->middleware());
        for ($index = 0; $index < 20; $index++) {
            $this->get('/identity/healthy')->assertOk();
        }
        self::assertSame($before, count($route->middleware()));
        self::assertSame(1, count(array_filter($route->middleware(), fn ($name) => $name === EnforceIdentity::class)));
    }

    public function test_controller_authentication_precedes_identity_enforcement(): void
    {
        config(['security.mode' => 'protect']);
        app(Firewall::class)->block('user', '1', 120);
        $this->asCredential('one', '/identity/controller')->assertForbidden();
        $this->asCredential('two', '/identity/controller')->assertOk();
    }

    public function test_report_only_signal_before_authentication_cannot_change_the_native_response(): void
    {
        config(['security.mode' => 'protect', 'security.incidents.driver' => 'database']);
        $this->asCredential('one', '/identity/report-before')->assertOk();
        self::assertSame(1, DB::table('security_incident_occurrences')->count());
        $data = json_decode(DB::table('security_incidents')->value('payload'), true, 32, JSON_THROW_ON_ERROR);
        self::assertSame('monitor', $data['action']);
        self::assertFalse($data['explanation']['enforced']);
    }

    public function test_identity_policy_is_reapplied_to_the_verified_user_context(): void
    {
        config(['security.mode' => 'protect']);
        $this->app->bind(RequestPolicyResolver::class, fn () => new class implements RequestPolicyResolver
        {
            public function resolve(RequestContext $context): array
            {
                return $context->afterAuthentication && $context->request->user()?->getAuthIdentifier() === 1 ? ['methods' => ['POST']] : [];
            }
        });
        $this->asCredential('one')->assertForbidden();
        $this->asCredential('two')->assertOk();
    }

    public function test_authenticated_phase_policy_failure_fails_closed(): void
    {
        config(['security.mode' => 'protect', 'security.failure' => 'open']);
        $this->app->bind(RequestPolicyResolver::class, fn () => new class implements RequestPolicyResolver
        {
            public function resolve(RequestContext $context): array
            {
                if ($context->afterAuthentication) {
                    throw new \RuntimeException('Identity policy unavailable.');
                }

                return [];
            }
        });
        $this->asCredential('one')->assertStatus(503);
    }

    public function test_request_local_trace_is_released_after_success_and_host_failure(): void
    {
        config(['security.mode' => 'protect', 'security.policies' => ['/direct' => ['concurrency' => 1]]]);
        foreach ([false, true] as $throw) {
            $request = Request::create('/direct');
            $reference = null;
            try {
                $response = app(EnforceIdentity::class)->handle($request, function (Request $current) use (&$reference, $throw) {
                    $reference = \WeakReference::create($current->attributes->get('_shield_trace'));
                    if ($throw) {
                        throw new \RuntimeException('host fixture');
                    }

                    return response('ok');
                });
                self::assertFalse($throw);
                self::assertSame(200, $response->getStatusCode());
            } catch (\RuntimeException $error) {
                self::assertTrue($throw);
                self::assertSame('host fixture', $error->getMessage());
                unset($error);

            }
            self::assertNotNull($reference);
            gc_collect_cycles();
            $retained = $reference->get();
            if (! function_exists('xdebug_info') || ! in_array('debug', xdebug_info('mode'), true)) {
                self::assertNull($retained);
            }
            if ($retained !== null) {
                // Xdebug can retain an unwound frame. Retained DTOs must already be scrubbed.
                self::assertFalse(isset($retained->context));
                self::assertSame([], $retained->findings);
                self::assertSame([], $retained->observations);
                self::assertSame([], $retained->settings);
            }
            self::assertFalse($request->attributes->has('_shield_trace'));
            self::assertFalse($request->attributes->has('_shield_rate_leases'));
        }
    }

    public function test_monitor_and_emergency_modes_observe_user_restrictions_without_enforcement(): void
    {
        config(['security.mode' => 'monitor', 'security.incidents.driver' => 'database']);
        app(Firewall::class)->block('user', '1', 120);
        $this->asCredential('one')->assertOk();
        config(['security.mode' => 'protect', 'security.emergency_disable' => true]);
        $this->asCredential('one')->assertOk();
        self::assertSame(2, DB::table('security_incident_occurrences')->count());
        self::assertSame(['monitor'], DB::table('security_incidents')->pluck('action')->all());
    }

    public function test_security_rejection_is_not_misclassified_as_a_host_authentication_failure(): void
    {
        config(['security.mode' => 'protect', 'security.incidents.driver' => 'database', 'security.behaviour.failures' => 1]);
        app(Firewall::class)->block('user', '1', 120);
        $this->asCredential('one')->assertForbidden();
        self::assertSame(1, DB::table('security_incident_occurrences')->count());
        $data = json_decode(DB::table('security_incidents')->value('payload'), true, 32, JSON_THROW_ON_ERROR);
        self::assertSame('block', $data['action']);
        self::assertTrue($data['explanation']['enforced']);
        self::assertSame(403, $data['explanation']['response_status']);
        self::assertNotContains('behaviour.403', array_column($data['rules'], 'rule'));
    }

    public function test_public_route_does_not_force_a_user_lookup_or_warm_database_query(): void
    {
        config(['security.mode' => 'protect']);
        app(FirewallStore::class)->snapshot();
        // Warm both authoritative controls; retain the original zero-query and
        // no-forced-user-resolution assertions for the actual public request.
        app(State::class)->mode();
        DB::enableQueryLog();
        DB::flushQueryLog();
        try {
            $this->get('/identity/healthy')->assertOk();
            self::assertSame([], DB::getQueryLog());
            $request = Request::create('/direct-public');
            $request->setUserResolver(fn () => throw new \RuntimeException('A public request must not force user resolution.'));
            $response = app(EnforceIdentity::class)->handle($request, fn () => response('ok'));
            self::assertSame(200, $response->getStatusCode());
        } finally {
            DB::disableQueryLog();
        }
    }

    public function test_public_user_resolution_is_an_explicit_opt_in(): void
    {
        config(['security.mode' => 'protect', 'security.identity.resolve_public_users' => true]);
        app(Firewall::class)->block('user', '1', 120);
        $request = Request::create('/direct-public');
        $request->setUserResolver(fn () => new GenericUser(['id' => 1]));
        $response = app(EnforceIdentity::class)->handle($request, fn () => response('must not execute'));
        self::assertSame(403, $response->getStatusCode());
    }

    public function test_controller_basic_authentication_uses_the_verified_named_guard(): void
    {
        config(['security.mode' => 'protect']);
        app(Firewall::class)->block('user', '1', 120);
        $this->withBasicAuth('one', 'fixture-password')->getJson('/identity/basic')->assertForbidden();
    }

    public function test_host_authorization_and_csrf_failures_are_not_password_failure_signals(): void
    {
        config(['security.mode' => 'protect', 'security.incidents.driver' => 'database', 'security.behaviour.failures' => 1]);
        $this->get('/identity/forbidden')->assertForbidden();
        $this->get('/identity/csrf')->assertStatus(419);
        $categories = [];
        foreach (DB::table('security_incidents')->pluck('payload') as $payload) {
            $data = json_decode($payload, true, 32, JSON_THROW_ON_ERROR);
            $categories = array_merge($categories, array_column($data['rules'], 'category'));
        }
        self::assertContains('authorization_failure', $categories);
        self::assertContains('csrf_failure', $categories);
        self::assertNotContains('authentication_failure', $categories);
    }
}
