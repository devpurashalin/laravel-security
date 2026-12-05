<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

use DevpuraShalin\Security\Data\IdempotencyClaim;

/** Optional extension preserving the actual HTTP status of an uncertain outcome. */
interface UncertainIdempotencyStore extends IdempotencyStore
{
    public function finishUncertain(IdempotencyClaim $claim, int $responseStatus): void;
}
