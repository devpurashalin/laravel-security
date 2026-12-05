<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

use DevpuraShalin\Security\Data\IdempotencyClaim;

interface IdempotencyStore
{
    /** Scope/key/body fingerprints must be keyed hashes, not raw identifiers or content. */
    public function claim(string $id, string $requestHash, int $seconds): IdempotencyClaim;

    public function finish(IdempotencyClaim $claim, int $responseStatus): void;

    /** Authorized administrator only: reconcile business outcome and stop the original worker first. */
    public function resolve(string $id, int $responseStatus, string $actor): void;

    public function prune(int $maximum = 1000): int;
}
