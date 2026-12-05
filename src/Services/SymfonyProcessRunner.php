<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\TimedProcessRunner;
use Symfony\Component\Process\Process;

final class SymfonyProcessRunner implements TimedProcessRunner
{
    public function run(array $arguments, string $directory, int $timeout): array
    {
        $process = new Process($arguments, $directory);
        $process->setTimeout($timeout);
        $process->run();

        return ['exit_code' => $process->getExitCode(), 'output' => $process->getOutput()];
    }

    public function runTimed(array $arguments, string $directory, float $timeout, int $outputLimit = 65536): array
    {
        if (! is_finite($timeout) || $timeout <= 0 || $timeout > 120 || $outputLimit < 1 || $outputLimit > 1048576) {
            throw new \InvalidArgumentException('Invalid bounded process policy.');
        }
        $process = new Process($arguments, $directory);
        $process->setTimeout($timeout);
        $process->disableOutput();
        $output = '';
        $stderr = '';
        $discard = false;
        try {
            $process->run(static function (string $type, string $chunk) use (&$output, &$stderr, &$discard, $outputLimit): void {
                // stop()/destruction may drain pipes again after the first exception.
                if ($discard) {
                    return;
                }
                if (strlen($output) + strlen($stderr) + strlen($chunk) > $outputLimit) {
                    $discard = true;
                    throw new \RuntimeException('Child process output exceeds its budget.');
                }
                if ($type === Process::OUT) {
                    $output .= $chunk;
                } else {
                    $stderr .= $chunk;
                }
            });
        } finally {
            $discard = true;
            $process->stop(0);
        }
        $status = $process->getExitCode();
        if ($status === null) {
            throw new \RuntimeException('Bounded child process did not report an exit status.');
        }

        return ['exit_code' => $status, 'output' => $output, 'stderr' => $stderr];
    }
}
