<?php

namespace DevpuraShalin\Security\Tests\Unit;

use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Detectors\InputDetector;
use DevpuraShalin\Security\Detectors\SensitiveResourceDetector;
use DevpuraShalin\Security\Engine\Registry;
use DevpuraShalin\Security\Engine\Scorer;
use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Services\State;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Http\Request;
use PHPUnit\Framework\Attributes\DataProvider;

final class EngineTest extends TestCase
{
    private function context(string $uri): RequestContext
    {
        return RequestContext::from(Request::create($uri), app(TenantResolver::class), app(Redactor::class));
    }

    public static function sensitive(): array
    {
        return array_map(fn ($x) => [$x], ['/.env', '/.env.backup', '/%252egit/config', '/app/Models/User.php', '/backup.sql', '/a/../.env', '/composer.lock', '/storage/logs/laravel.log', '/%00.env', '/id_rsa', '/foo%5c.env']);
    }

    #[DataProvider('sensitive')]
    public function test_sensitive_paths(string $uri): void
    {
        $findings = iterator_to_array((new SensitiveResourceDetector)->inspect($this->context($uri)));
        self::assertNotEmpty($findings);
        self::assertTrue($findings[0]->immediate);
    }

    public static function legitimate(): array
    {
        return array_map(fn ($x) => [$x], ['/products', '/api/v1/orders', '/.well-known/security.txt', '/.well-known/acme-challenge/abc', '/images/banner.png']);
    }

    #[DataProvider('legitimate')]
    public function test_public_paths(string $uri): void
    {
        self::assertSame([], iterator_to_array((new SensitiveResourceDetector)->inspect($this->context($uri))));
    }

    public function test_scoring_deduplicates_and_modes(): void
    {
        $f = new Finding('a', 'sql', 80);
        $s = new Scorer;
        self::assertSame(80, $s->decide([$f, $f], 'protect')->score);
        self::assertSame('block', $s->decide([$f], 'protect')->action);
        self::assertSame('monitor', $s->decide([$f], 'monitor')->action);
        self::assertSame('block', $s->decide([new Finding('b', 'path', 1, 1, 'path', true)], 'protect')->action);
    }

    public function test_recursive_redaction_and_log_injection(): void
    {
        $r = new Redactor;
        self::assertSame(['nested' => ['password' => '[redacted]'], 'msg' => 'ab'], $r->clean(['nested' => ['password' => 'secret'], 'msg' => "a\nb"]));
        self::assertNotSame($r->fingerprint('a'), $r->fingerprint('b'));
    }

    public function test_input_patterns(): void
    {
        foreach (['?q=union+select+password', '?q=%3Cscript%3E', '?q=%3Bcurl+example.com', '?q=../../etc/passwd', '?q=php://input', '?q={{7*7}}'] as $query) {
            self::assertNotEmpty(iterator_to_array((new InputDetector)->inspect($this->context('/search'.$query))), $query);
        }
    }

    public function test_legitimate_api_clients(): void
    {
        $r = Request::create('/api/items?search=hello');
        $r->headers->set('User-Agent', 'curl/8.0');
        $c = RequestContext::from($r, app(TenantResolver::class), app(Redactor::class));
        self::assertSame([], iterator_to_array((new InputDetector)->inspect($c)));
    }

    public function test_registry(): void
    {
        app(Registry::class)->inspect($this->context('/hello'));
        self::assertTrue(true);
    }

    public function test_atomic_counter_and_runtime_mode(): void
    {
        $s = app(State::class);
        self::assertSame(1, $s->hit('a', 60));
        self::assertSame(2, $s->hit('a', 60));
        $s->setMode('protect');
        self::assertSame('protect', $s->mode());
    }

    public function test_untrusted_forwarding_header(): void
    {
        $r = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '192.0.2.1', 'HTTP_X_FORWARDED_FOR' => '8.8.8.8']);
        self::assertSame('192.0.2.1', RequestContext::from($r, app(TenantResolver::class), app(Redactor::class))->ip);
    }
}
