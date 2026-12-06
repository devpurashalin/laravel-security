<?php

namespace DevpuraShalin\Security\Tests\Fixtures;

use Closure;
use Illuminate\Http\Request;

final class ThrowBeforeShield
{
    public function handle(Request $request, Closure $next): never
    {
        throw new \RuntimeException('APP_KEY=base64:controlled-private-response-fixture-123456');
    }
}
