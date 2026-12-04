<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\ProcessRunner;
use Symfony\Component\Process\Process;

final class SymfonyProcessRunner implements ProcessRunner
{
    public function run(array $arguments, string $directory, int $timeout): array
    {
        $process = new Process($arguments, $directory);
        $process->setTimeout($timeout);
        $process->run();

        return ['exit_code' => $process->getExitCode(), 'output' => $process->getOutput()];
    }
}
