<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\Detector;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Engine\Registry;
use DevpuraShalin\Security\Middleware\InspectRequest;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Http\Request;

final class FailureTest extends TestCase
{
    public function test_host_exception_never_reexecutes_request_in_all_modes(): void
    {
        foreach (['disabled', 'monitor'] as $mode) {
            config(['security.mode' => $mode]);
            $calls = 0;
            try {
                app(InspectRequest::class)->handle(Request::create('/hello'), function () use (&$calls) {
                    $calls++;
                    throw new \RuntimeException('host error');
                });
                self::fail('Exception expected');
            } catch (\RuntimeException $e) {
                self::assertSame('host error', $e->getMessage());
                self::assertSame(1, $calls);
            }
        }
    }

    public function test_failure_policy_is_explicit(): void
    {
        app(Registry::class)->register(new class implements Detector
        {
            public function inspect(RequestContext $context): iterable
            {
                throw new \RuntimeException('detector failed');
            }
        });
        $middleware = app(InspectRequest::class);
        $next = fn () => response('ok');
        config(['security.failure' => 'open']);
        self::assertSame(200, $middleware->handle(Request::create('/hello'), $next)->getStatusCode());
        config(['security.failure' => 'closed']);
        self::assertSame(503, $middleware->handle(Request::create('/hello'), $next)->getStatusCode());
    }

    public function test_duplicate_registration_inspects_once(): void
    {
        $count = 0;
        app(Registry::class)->register(new class($count) implements Detector
        {
            public function __construct(private int &$count) {}

            public function inspect(RequestContext $context): iterable
            {
                $this->count++;

                return [];
            }
        });
        $r = Request::create('/');
        $m = app(InspectRequest::class);
        $m->handle($r, fn ($r) => $m->handle($r, fn () => response('ok')));
        self::assertSame(1, $count);
    }
}
