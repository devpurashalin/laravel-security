<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

use DevpuraShalin\Security\Files\QuarantineFile;

/** Trusted SDK. Web callers must use native Gate and trusted tenant resolution. */
interface IncidentExportStore
{
    public function request(?string $tenant, string $actor, string $format, array $filters): array;

    public function process(string $id): void;

    public function find(string $id, ?string $tenant, string $actor): ?array;

    public function open(string $id, ?string $tenant, string $actor): QuarantineFile;

    public function remove(string $id, ?string $tenant, string $actor): bool;

    public function prune(int $limit = 25): int;
}
