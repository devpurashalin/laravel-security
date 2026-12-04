<?php

namespace DevpuraShalin\Security\Tests\Feature;

use DevpuraShalin\Security\Middleware\InspectRequest;
use DevpuraShalin\Security\SecurityServiceProvider;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Contracts\Http\Kernel;

final class ProviderTest extends TestCase
{
    public function test_global_middleware_registers_when_kernel_is_already_resolved_without_duplicates(): void
    {
        $kernel = $this->app->make(Kernel::class);
        $kernel->setGlobalMiddleware([]);
        $provider = new SecurityServiceProvider($this->app);
        $provider->boot();
        $provider->boot();
        self::assertSame([InspectRequest::class], $kernel->getGlobalMiddleware());
    }
}
