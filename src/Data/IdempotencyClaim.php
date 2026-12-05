<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Data;

final readonly class IdempotencyClaim
{
    public function __construct(public string $state, public string $id, public ?string $owner, public int $expires, public ?int $responseStatus = null) {}
}
