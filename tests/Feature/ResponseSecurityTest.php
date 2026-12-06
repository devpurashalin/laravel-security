<?php

namespace DevpuraShalin\Security\Tests\Feature;

use DevpuraShalin\Security\Contracts\CspNonceResolver;
use DevpuraShalin\Security\Services\ConfigurationAuditor;
use DevpuraShalin\Security\Services\ResponsePolicy;
use DevpuraShalin\Security\Services\ResponseSecurity;
use DevpuraShalin\Security\Tests\Fixtures\ThrowBeforeShield;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Vite;
use Symfony\Component\HttpFoundation\BinaryFileResponse;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\StreamedResponse;

final class ResponseSecurityTest extends TestCase
{
    private const SECRET = 'base64:controlled-private-response-fixture-123456';

    protected function defineRoutes($router): void
    {
        Route::get('/response/html', function (Request $request) {
            $nonce = config('shield_test_nonce');
            $request->attributes->set('_security_csp_nonce', $nonce);

            return response(Blade::render('<script nonce="{{ $nonce }}">window.fixture=true;</script>', ['nonce' => $nonce]))->header('Content-Type', 'text/html');
        });
        Route::get('/response/vite', function () {
            Vite::useCspNonce(config('shield_test_nonce'));

            return response(Blade::render('<script nonce="{{ $nonce }}">window.fixture=true;</script>', ['nonce' => Vite::cspNonce()]))->header('Content-Type', 'text/html');
        });
        Route::get('/response/preserved', fn () => response('host-body', 202, ['Content-Security-Policy' => "default-src 'none'", 'Strict-Transport-Security' => 'max-age=7', 'Server' => 'private-implementation-fixture', 'X-Content-Type-Options' => 'host-value']));
        Route::get('/response/plain', fn () => response('host-body'));
        Route::get('/response/sensitive', fn () => response()->json(['original' => true]));
        Route::get('/response/marked', function (Request $request) {
            $request->attributes->set('_security_sensitive_response', true);

            return response('marked');
        });
        Route::get('/response/json', fn () => response()->json(['APP_KEY' => self::SECRET, 'original' => true]));
        Route::get('/response/throw', fn () => throw new \RuntimeException('APP_KEY='.self::SECRET));
    }

    private function csp(): void
    {
        config(['security.response.csp.enabled' => true, 'security.response.csp.report_only' => false,
            'security.response.csp.directives' => ['default-src' => ["'self'"], 'script-src' => ["'self'", "'nonce-{nonce}'"]]]);
    }

    public function test_actual_blade_nonce_is_reused_without_altering_body_and_never_leaks_between_requests(): void
    {
        $this->csp();
        foreach (['trusted-server-nonce-0001', 'trusted-server-nonce-0002'] as $nonce) {
            config(['shield_test_nonce' => $nonce]);
            $response = $this->get('/response/html')->assertOk();
            $response->assertHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'nonce-".$nonce."'");
            self::assertSame('<script nonce="'.$nonce.'">window.fixture=true;</script>', $response->getContent());
        }
        config(['shield_test_nonce' => null, 'security.response.csp.directives.script-src' => ["'unsafe-inline'", "'nonce-{nonce}'"]]);
        $this->get('/response/html')->assertOk()->assertHeader('Content-Security-Policy', "default-src 'self'; script-src 'none'");
        $this->get('/response/html', ['X-Csp-Nonce' => 'untrusted-client-nonce-0001'])->assertOk()->assertHeader('Content-Security-Policy', "default-src 'self'; script-src 'none'");
    }

    public function test_native_laravel_vite_nonce_integration_and_report_only_policy(): void
    {
        $this->csp();
        config(['security.response.csp.nonce_source' => 'vite', 'security.response.csp.report_only' => true, 'shield_test_nonce' => 'vite-server-nonce-0000001']);
        $response = $this->get('/response/vite')->assertOk()->assertHeader('Content-Security-Policy-Report-Only', "default-src 'self'; script-src 'self' 'nonce-vite-server-nonce-0000001'");
        self::assertFalse($response->headers->has('Content-Security-Policy'));
        self::assertStringContainsString('nonce="vite-server-nonce-0000001"', $response->getContent());
        config(['shield_test_nonce' => 'vite-server-nonce-0000002']);
        $this->get('/response/vite')->assertOk()->assertHeader('Content-Security-Policy-Report-Only', "default-src 'self'; script-src 'self' 'nonce-vite-server-nonce-0000002'");
    }

    public function test_existing_host_headers_status_and_body_are_preserved_until_explicit_overwrite(): void
    {
        config(['security.response.csp.enabled' => true, 'security.response.csp.report_only' => false, 'security.response.hsts.enabled' => true]);
        $response = $this->get('https://localhost/response/preserved')->assertStatus(202)->assertSee('host-body');
        $response->assertHeader('Content-Security-Policy', "default-src 'none'")->assertHeader('Strict-Transport-Security', 'max-age=7')->assertHeader('X-Content-Type-Options', 'host-value');
        config(['security.response.overwrite' => true, 'security.response.remove_headers' => ['Server']]);
        $response = $this->get('https://localhost/response/preserved')->assertStatus(202)->assertSee('host-body');
        $response->assertHeader('X-Content-Type-Options', 'nosniff')->assertHeader('Strict-Transport-Security', 'max-age=31536000');
        self::assertFalse($response->headers->has('Server'));
        self::assertSame("default-src 'self'; base-uri 'self'; frame-ancestors 'self'", $response->headers->get('Content-Security-Policy'));
    }

    public function test_hsts_uses_actual_secure_request_and_preload_requires_valid_configuration(): void
    {
        config(['security.response.hsts.enabled' => true, 'security.response.hsts.include_subdomains' => true, 'security.response.hsts.preload' => true]);
        $response = $this->get('http://localhost/response/plain')->assertOk();
        self::assertFalse($response->headers->has('Strict-Transport-Security'));
        $this->get('https://localhost/response/plain')->assertOk()->assertHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
        config(['security.response.hsts.max_age' => 0]);
        $this->expectException(\InvalidArgumentException::class);
        ResponsePolicy::load();
    }

    public function test_sensitive_cache_control_is_explicit_canonical_and_preserves_json_payload(): void
    {
        config(['security.response.sensitive_cache.enabled' => true, 'security.response.sensitive_cache.paths' => ['/response/sensitive']]);
        $response = $this->get('/response/sensitive')->assertExactJson(['original' => true]);
        self::assertFalse($response->headers->hasCacheControlDirective('no-store'));
        config(['security.response.sensitive_cache.overwrite' => true]);
        $response = $this->get('/response/%73ensitive')->assertOk()->assertExactJson(['original' => true]);
        self::assertTrue($response->headers->hasCacheControlDirective('no-store'));
        self::assertTrue($response->headers->hasCacheControlDirective('private'));
        self::assertTrue($this->get('/response/marked')->assertOk()->headers->hasCacheControlDirective('no-store'));
        self::assertFalse($this->get('/response/plain?sensitive=1')->assertOk()->headers->hasCacheControlDirective('no-store'));
    }

    public function test_json_disclosure_is_observed_once_without_rewriting_or_persisting_private_bytes(): void
    {
        config(['security.mode' => 'protect', 'security.response.inspect' => true, 'security.incidents.driver' => 'database']);
        $this->getJson('/response/json')->assertOk()->assertExactJson(['APP_KEY' => self::SECRET, 'original' => true]);
        self::assertSame(1, DB::table('security_incident_occurrences')->count());
        $payload = DB::table('security_incidents')->value('payload');
        self::assertStringNotContainsString(self::SECRET, $payload);
        self::assertSame('monitor', json_decode($payload, true)['action']);
        self::assertFalse(json_decode($payload, true)['explanation']['enforced']);
    }

    public function test_native_exception_renderer_is_observed_without_swallowing_or_changing_host_error(): void
    {
        config(['app.debug' => true, 'security.response.inspect' => true, 'security.response.max_bytes' => 262144, 'security.incidents.driver' => 'database']);
        $this->app->make(Kernel::class)->prependMiddleware(ThrowBeforeShield::class);
        $response = $this->getJson('/response/throw')->assertStatus(500)->assertHeader('X-Content-Type-Options', 'nosniff');
        self::assertSame('APP_KEY='.self::SECRET, $response->json('message'));
        self::assertSame(1, DB::table('security_incident_occurrences')->count());
        $payload = DB::table('security_incidents')->value('payload');
        self::assertStringNotContainsString(self::SECRET, $payload);
        self::assertSame('rendered_response', json_decode($payload, true)['explanation']['phase']);
        self::assertFalse(json_decode($payload, true)['explanation']['enforced']);
    }

    public function test_controller_exception_uses_the_existing_post_response_path_without_duplicate_records(): void
    {
        config(['app.debug' => true, 'security.response.inspect' => true, 'security.response.max_bytes' => 262144, 'security.incidents.driver' => 'database']);
        $response = $this->getJson('/response/throw')->assertStatus(500)->assertHeader('X-Content-Type-Options', 'nosniff');
        self::assertSame('APP_KEY='.self::SECRET, $response->json('message'));
        self::assertSame(1, DB::table('security_incident_occurrences')->count());
        $payload = json_decode(DB::table('security_incidents')->value('payload'), true);
        self::assertSame(500, $payload['explanation']['response_status']);
        self::assertFalse($payload['explanation']['enforced']);
        self::assertFalse(app(ResponseSecurity::class)->wasInspected(app(Request::class)));
    }

    public function test_optional_header_audit_records_names_not_server_values_and_removal_is_effective(): void
    {
        config(['security.response.audit' => true, 'security.incidents.driver' => 'database']);
        $this->get('/response/preserved')->assertStatus(202);
        self::assertSame(1, DB::table('security_incidents')->count());
        self::assertStringNotContainsString('private-implementation-fixture', DB::table('security_incidents')->value('payload'));
        config(['security.response.remove_headers' => ['Server'], 'security.response.overwrite' => true]);
        $response = $this->get('/response/preserved')->assertStatus(202);
        self::assertFalse($response->headers->has('Server'));
    }

    public function test_streams_binary_compressed_and_excessive_bodies_are_not_consumed(): void
    {
        config(['security.response.inspect' => true]);
        $guard = app(ResponseSecurity::class);
        $request = Request::create('https://localhost/response/plain');
        $stream = new class(fn () => throw new \LogicException('Stream callback executed.')) extends StreamedResponse
        {
            public bool $touched = false;

            public function getContent(): string|false
            {
                $this->touched = true;
                throw new \LogicException('Stream content inspected.');
            }
        };
        $stream->headers->set('Content-Type', 'text/plain');
        self::assertSame([], $guard->findings($request, $stream));
        self::assertFalse($stream->touched);
        $path = tempnam(sys_get_temp_dir(), 'shield-response-binary-');
        try {
            file_put_contents($path, 'APP_KEY='.self::SECRET);
            $binary = new class($path) extends BinaryFileResponse
            {
                public bool $touched = false;

                public function getContent(): string|false
                {
                    $this->touched = true;
                    throw new \LogicException('Binary content inspected.');
                }
            };
            self::assertSame([], $guard->findings($request, $binary));
            self::assertFalse($binary->touched);
        } finally {
            unlink($path);
        }
        $compressed = new Response(gzencode('APP_KEY='.self::SECRET), 200, ['Content-Type' => 'text/plain', 'Content-Encoding' => 'gzip']);
        self::assertSame([], $guard->findings($request, $compressed));
        config(['security.response.max_bytes' => 16]);
        self::assertSame([], $guard->findings($request, new Response('APP_KEY='.self::SECRET, 200, ['Content-Type' => 'text/plain'])));
        $guard->finish($request);
        self::assertFalse($guard->wasInspected($request));
    }

    public function test_explicit_inspection_exception_does_not_change_json_or_consume_application_data(): void
    {
        config(['security.response.inspect' => true, 'security.response.inspect_except' => ['/response/json'], 'security.incidents.driver' => 'database']);
        $this->getJson('/response/json')->assertOk()->assertExactJson(['APP_KEY' => self::SECRET, 'original' => true]);
        self::assertSame(0, DB::table('security_incidents')->count());
    }

    public function test_invalid_policy_is_audited_and_csp_failure_is_restrictive_without_masking_host_response(): void
    {
        $this->csp();
        config(['security.response.headers' => ["Bad\r\nName" => 'value']]);
        $findings = app(ConfigurationAuditor::class)->audit();
        self::assertContains('security.response', array_column($findings, 'configuration'));
        $this->get('/response/plain')->assertOk()->assertSee('host-body')->assertHeader('Content-Security-Policy', "default-src 'none'; base-uri 'none'; frame-ancestors 'none'");
    }

    public function test_custom_nonce_provider_remains_an_explicit_trusted_extension(): void
    {
        $this->app->bind(CspNonceResolver::class, fn () => new class implements CspNonceResolver
        {
            public function resolve(Request $request): ?string
            {
                return 'custom-server-nonce-00001';
            }
        });
        $this->csp();
        $this->get('/response/plain')->assertOk()->assertHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'nonce-custom-server-nonce-00001'");
    }
}
