<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\Clock;

final class SystemClock implements Clock
{
    public function timestamp(): int
    {
        return time();
    }
}
