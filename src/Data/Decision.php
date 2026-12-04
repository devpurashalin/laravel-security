<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Data;

final readonly class Decision
{
    public function __construct(public int $score, public string $action, public array $findings, public int $retryAfter = 60, public array $explanation = []) {}
}
