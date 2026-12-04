<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

interface FirewallStore
{
    /** Returns a bounded, versioned snapshot; warm reads must not require a database query. */
    public function snapshot(): array;

    /** The change and its audit record must be committed atomically. */
    public function change(string $id, ?array $rule, array $audit): void;
}
