<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

interface Clock
{
    /** Unix seconds for bounded monitoring windows; distributed enforcement uses its own authority. */
    public function timestamp(): int;
}
