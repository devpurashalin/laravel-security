<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

use DevpuraShalin\Security\Data\RequestContext;

interface RateIdentityResolver
{
    /** Return trusted identity data; it is fingerprinted before entering a cache key. */
    public function resolve(RequestContext $context, string $scope): ?string;
}
