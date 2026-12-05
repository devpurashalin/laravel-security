<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

use DevpuraShalin\Security\Files\QuarantineFile;
use Symfony\Component\HttpFoundation\File\UploadedFile;

/** Trusted storage API. Web callers must use authorized, trusted tenant resolution. */
interface QuarantineStore
{
    public function stage(#[\SensitiveParameter] UploadedFile $file, ?string $tenant, string $actor): array;

    public function inspect(string $id, ?string $tenant, string $actor): array;

    /** allTenants is privileged application-wide maintenance, never a request-selected scope. */
    public function inspectPending(int $limit, string $actor, ?string $tenant = null, bool $allTenants = false): array;

    public function find(string $id, ?string $tenant): ?array;

    public function listing(?string $tenant, int $limit = 50, ?string $before = null, bool $allTenants = false): array;

    /** Supported review actions: reject, rescan. Infected files cannot be manually approved. */
    public function review(string $id, ?string $tenant, string $action, string $actor): array;

    public function openApproved(string $id, ?string $tenant, string $actor): QuarantineFile;

    public function prune(int $limit = 100, ?string $tenant = null, bool $allTenants = false): int;
}
