<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Data;

final readonly class FileScanResult
{
    public function __construct(public string $status, public string $reason)
    {
        if (! in_array($status, ['clean', 'infected', 'unavailable', 'unscanned'], true) || ! preg_match('/^[a-z0-9_.-]{1,64}$/D', $reason)) {
            throw new \InvalidArgumentException('Invalid bounded scanner verdict.');
        }
    }
}
