<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

use DevpuraShalin\Security\Data\IncidentArchiveFile;

/** Trusted durable sink: never expire an uncommitted retention batch or expose public URLs. */
interface IncidentArchiveStore
{
    public function put(#[\SensitiveParameter] mixed $stream, int $bytes, string $digest, array $manifest, ?string $tenant, string $actor, ?float $deadline = null): array;

    public function find(string $id, ?string $tenant): ?array;

    public function listing(?string $tenant, int $limit = 25, ?string $before = null): array;

    public function open(string $id, ?string $tenant, string $actor, ?float $deadline = null): IncidentArchiveFile;

    public function remove(string $id, ?string $tenant, string $actor): bool;

    public function prune(int $limit = 25): int;
}
