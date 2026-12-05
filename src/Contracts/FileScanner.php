<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

use DevpuraShalin\Security\Data\FileScanResult;

interface FileScanner
{
    /** Scan from the current position of an owned readable resource; never execute content. */
    public function scan(#[\SensitiveParameter] mixed $stream, int $maximumBytes, float $timeout): FileScanResult;
}
