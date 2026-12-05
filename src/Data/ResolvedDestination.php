<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Data;

/** Produced only by a trusted destination policy, never directly from client fields. */
final readonly class ResolvedDestination
{
    public function __construct(public string $url, public string $host, public int $port, public string $ip) {}
}
