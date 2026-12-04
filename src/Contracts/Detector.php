<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\RequestContext;

interface Detector
{
    /** @return iterable<Finding> */
    public function inspect(RequestContext $context): iterable;
}
