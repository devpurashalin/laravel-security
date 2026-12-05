<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

use DevpuraShalin\Security\Data\ResolvedDestination;

interface OutgoingDestinationPolicy
{
    /** Validate the URL and every DNS answer, then return an immutable pinned target within the remaining seconds. */
    public function resolve(#[\SensitiveParameter] string $url, float $remainingSeconds): ResolvedDestination;
}
