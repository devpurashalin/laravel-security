<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

interface ProcessRunner
{
    public function run(array $arguments, string $directory, int $timeout): array;
}
