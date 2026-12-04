<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

use DevpuraShalin\Security\Data\RequestContext;

interface RequestPolicyResolver
{
    public function resolve(RequestContext $context): array;
}
