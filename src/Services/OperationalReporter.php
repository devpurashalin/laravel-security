<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use Illuminate\Support\Facades\Log;

/** Bounded operational metadata only; never store an exception object or its arguments. */
final class OperationalReporter
{
    private int $loggingFailures = 0;

    private bool $visibilityLost = false;

    private int $coalescedFaults = 0;

    private array $lastLogged = ['operational_fault' => 0];

    public function error(string $code, #[\SensitiveParameter] \Throwable $error): void
    {
        $code = preg_match('/^[a-z0-9_.-]{1,64}$/D', $code) ? $code : 'operational_fault';
        if (! isset($this->lastLogged[$code]) && count($this->lastLogged) >= 32) {
            $code = 'operational_fault';
        }
        $now = hrtime(true);
        $last = $this->lastLogged[$code] ?? 0;
        if ($last > 0 && $now - $last < 60000000000) {
            if ($this->coalescedFaults < PHP_INT_MAX) {
                $this->coalescedFaults++;
            }

            return;
        }
        $this->lastLogged[$code] = $now;
        $class = preg_match('/^[A-Za-z0-9_\\\\]{1,192}$/D', $error::class) ? $error::class : 'custom_exception';
        try {
            Log::error('Security Shield operational fault', ['code' => $code, 'exception' => $class]);

            return;
        } catch (\Throwable) {
            if ($this->loggingFailures < PHP_INT_MAX) {
                $this->loggingFailures++;
            }
        }
        $line = json_encode(['security_shield' => $code, 'exception' => $class, 'logging_unavailable' => true], JSON_THROW_ON_ERROR);
        try {
            if (error_log($line)) {
                return;
            }
        } catch (\Throwable) {
            // Continue to the independent stderr channel, without original arguments.
        }
        try {
            if (file_put_contents('php://stderr', $line."\n") !== false) {
                return;
            }
        } catch (\Throwable) {
            // Preserve the completed host operation; health exposes lost visibility.
        }
        $this->visibilityLost = true;
    }

    public function status(): array
    {
        return ['logging_failures' => $this->loggingFailures, 'visibility_lost' => $this->visibilityLost, 'coalesced_faults' => $this->coalescedFaults];
    }
}
