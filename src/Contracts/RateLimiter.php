<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

use DevpuraShalin\Security\Data\RateLimitResult;

interface RateLimiter
{
    public function consume(string $subject, array $windows, int $concurrency = 0, int $leaseSeconds = 120): RateLimitResult;

    public function release(array $lease): void;

    /** Expired permits cannot be resurrected. */
    public function renew(array $lease, int $seconds): bool;
}
