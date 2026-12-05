<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Http;

use Illuminate\Http\Client\Factory;

/** Keeps Laravel fakes/recording without inheriting or mutating host global request options/middleware. */
final class IsolatedHttpFactory extends Factory
{
    protected $allowedStrayRequestUrls = [];

    public function __construct(private Factory $original)
    {
        parent::__construct($original->getDispatcher());
        $this->stubCallbacks = $original->stubCallbacks;
        $this->preventStrayRequests = $original->preventStrayRequests;
        // Read optional inherited state across supported framework versions:
        // Laravel 12.0 had no allowlist property. Never alter the original factory.
        $compatibilityState = get_object_vars($original);
        $this->allowedStrayRequestUrls = $compatibilityState['allowedStrayRequestUrls'] ?? [];
    }

    public function recordRequestResponsePair($request, $response): void
    {
        $this->original->recordRequestResponsePair($request, $response);
    }
}
