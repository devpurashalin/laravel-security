<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

/** Cache-backend clock. Redis always uses its own server clock. */
interface RateClock
{
    public function milliseconds(): int;
}
