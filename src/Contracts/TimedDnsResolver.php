<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

interface TimedDnsResolver extends DnsResolver
{
    public function resolveWithin(string $host, float $remainingSeconds): array;
}
