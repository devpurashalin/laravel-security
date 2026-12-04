<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

interface DnsResolver
{
    /** @return list<string> */
    public function resolve(string $host): array;
}
