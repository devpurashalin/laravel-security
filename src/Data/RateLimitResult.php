<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Data;

final readonly class RateLimitResult
{
    public function __construct(public bool $allowed, public int $retryAfter, public int $remaining, public ?array $lease = null, public string $reason = 'budget') {}
}
