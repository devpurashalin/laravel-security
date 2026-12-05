<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

/** Optional bounded-output/fractional-deadline extension; base ProcessRunner remains compatible. */
interface TimedProcessRunner extends ProcessRunner
{
    /** @return array{exit_code: int, output: string, stderr: string} */
    public function runTimed(array $arguments, string $directory, float $timeout, int $outputLimit = 65536): array;
}
