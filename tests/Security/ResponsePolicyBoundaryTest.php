<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Services\ResponsePolicy;
use DevpuraShalin\Security\Services\ResponseSecurity;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final class ResponsePolicyBoundaryTest extends TestCase
{
    public function test_hostile_policies_cannot_inject_headers_or_bypass_resource_limits(): void
    {
        $original = config('security.response');
        foreach ([
            ['headers' => ['X-Test' => "safe\r\nSet-Cookie: injected=1"]],
            ['headers' => ['Invalid:Name' => 'value']],
            ['headers' => ['X-Test' => str_repeat('a', 4097)]],
            ['remove_headers' => ['X-Test\r\n']],
            ['csp.directives' => ['script-src' => ["'self'; default-src *"]]],
            ['csp.directives' => ['script-src' => ['https://{nonce}.invalid']]],
            ['csp.nonce_source' => 'header'],
            ['csp.nonce_attribute' => 'input.nonce'],
            ['hsts.preload' => true, 'hsts.include_subdomains' => false],
            ['hsts.preload' => true, 'hsts.include_subdomains' => true, 'hsts.max_age' => 60],
            ['max_bytes' => 262145], ['max_bytes' => '32768'], ['inspect' => 'false'],
            ['sensitive_cache.paths' => array_fill(0, 33, '/private/*')],
        ] as $changes) {
            config(['security.response' => $original]);
            foreach ($changes as $key => $value) {
                config(['security.response.'.$key => $value]);
            }
            try {
                ResponsePolicy::load();
                self::fail('Unsafe response configuration was accepted.');
            } catch (\InvalidArgumentException) {
                self::assertTrue(true);
            }
            $response = new Response('original-body', 202);
            self::assertSame($response, app(ResponseSecurity::class)->apply(Request::create('/'), $response));
            self::assertSame('original-body', $response->getContent());
            self::assertSame(202, $response->getStatusCode());
            self::assertFalse($response->headers->has('Set-Cookie'));
            self::assertSame('nosniff', $response->headers->get('X-Content-Type-Options'));
        }
    }
}
