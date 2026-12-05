<?php

namespace DevpuraShalin\Security\Tests\Feature;

use DevpuraShalin\Security\Contracts\DnsResolver;
use DevpuraShalin\Security\Http\SafeHttpClient;
use DevpuraShalin\Security\SecurityServiceProvider;
use DevpuraShalin\Security\Tests\Fixtures\HttpMacroState;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Support\Facades\Http;

final class OutgoingMacroTest extends TestCase
{
    private array $previousMacros;

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('security.outgoing.enabled', true);
        $app['config']->set('security.outgoing.laravel_macro', true);
        $app['config']->set('security.outgoing.allow', ['example.com']);
    }

    protected function setUp(): void
    {
        $this->previousMacros = HttpMacroState::snapshot();
        parent::setUp();
    }

    protected function tearDown(): void
    {
        HttpMacroState::restore($this->previousMacros);
        parent::tearDown();
    }

    public function test_opt_in_macro_resolves_the_current_application_and_preserves_http_fakes(): void
    {
        app()->bind(DnsResolver::class, fn () => new class implements DnsResolver
        {
            public function resolve(string $host): array
            {
                return ['93.184.216.34'];
            }
        });
        Http::fake(['example.com/*' => Http::response('protected')]);
        self::assertInstanceOf(SafeHttpClient::class, Http::securityShield());
        self::assertSame('protected', Http::securityShield()->get('https://example.com/test')->body());
        Http::assertSentCount(1);
    }

    public function test_existing_host_macro_is_not_overwritten_by_a_protection_claim(): void
    {
        Http::macro('securityShield', function () {
            return 'host-owned';
        });
        try {
            (new SecurityServiceProvider($this->app))->boot();
            self::fail('A conflicting host macro must remain an explicit configuration failure.');
        } catch (\LogicException $error) {
            self::assertStringContainsString('already registered', $error->getMessage());
            self::assertSame('host-owned', Http::securityShield());
        }
    }
}
