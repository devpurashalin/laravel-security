<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\RateLimiting;

use DevpuraShalin\Security\Contracts\RateClock;

final class SystemRateClock implements RateClock
{
    public function milliseconds(): int
    {
        return (int) floor(microtime(true) * 1000);
    }
}
