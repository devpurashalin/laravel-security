<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

interface RuntimeModeStore
{
    /** @return array{scope: string, revision: int, mode: ?string} */
    public function snapshot(): array;

    /** Trusted administrative API; null explicitly restores the configured mode. */
    public function change(?string $mode, string $actor, ?int $expectedRevision = null): array;

    public function history(int $limit = 50): array;
}
