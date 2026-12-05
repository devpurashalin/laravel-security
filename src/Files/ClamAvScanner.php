<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Files;

use DevpuraShalin\Security\Contracts\FileScanner;
use DevpuraShalin\Security\Data\FileScanResult;

/** Bounded clamd INSTREAM client. Only explicit local sockets/loopback are supported. */
final class ClamAvScanner implements FileScanner
{
    private string $endpoint;

    public function __construct(?string $endpoint = null)
    {
        $endpoint ??= config('security.uploads.clamav.endpoint', 'unix:///var/run/clamav/clamd.ctl');
        if (strlen($endpoint) > 1024 || preg_match('/[\x00-\x20\x7f]/', $endpoint)) {
            throw new \InvalidArgumentException('Invalid local scanner endpoint.');
        }
        if (str_starts_with($endpoint, 'unix:///') && strlen($endpoint) > 8) {
            $this->endpoint = $endpoint;

            return;
        }
        if (! preg_match('~^tcp://(?:127\.0\.0\.1|\[::1\]):([0-9]{1,5})$~D', $endpoint, $matches) || (int) $matches[1] < 1 || (int) $matches[1] > 65535) {
            throw new \InvalidArgumentException('Only explicitly configured local scanner endpoints are permitted.');
        }
        $this->endpoint = $endpoint;
    }

    public function scan(#[\SensitiveParameter] mixed $stream, int $maximumBytes, float $timeout): FileScanResult
    {
        if (! is_resource($stream) || get_resource_type($stream) !== 'stream' || $maximumBytes < 1 || $maximumBytes > 104857600 || ! is_finite($timeout) || $timeout <= 0 || $timeout > 30) {
            throw new \InvalidArgumentException('Invalid bounded scanner input.');
        }
        $deadline = hrtime(true) / 1e9 + $timeout;
        $socket = null;
        // Convert local I/O warnings to fixed errors, never filenames, payloads or
        // daemon-provided diagnostics. Restore the host handler on every outcome.
        set_error_handler(static function (): never {
            throw new \RuntimeException('Scanner I/O failed.');
        });
        try {
            $socket = stream_socket_client($this->endpoint, $number, $message, min(1, $timeout), STREAM_CLIENT_CONNECT);
            if ($socket === false || ! stream_set_blocking($socket, false)) {
                throw new \RuntimeException('Scanner connection failed.');
            }
            $this->write($socket, "zINSTREAM\0", $deadline);
            $total = 0;
            while (! feof($stream)) {
                $this->remaining($deadline);
                $chunk = fread($stream, min(32768, $maximumBytes - $total + 1));
                if ($chunk === false || ($chunk === '' && ! feof($stream))) {
                    throw new \RuntimeException('Scanner input stream failed.');
                }
                if ($chunk === '') {
                    break;
                }
                $total += strlen($chunk);
                if ($total > $maximumBytes) {
                    return new FileScanResult('unavailable', 'scanner.input_limit');
                }
                $this->write($socket, pack('N', strlen($chunk)).$chunk, $deadline);
            }
            $this->write($socket, pack('N', 0), $deadline);
            $reply = '';
            while (! str_contains($reply, "\0")) {
                $this->ready($socket, false, $deadline);
                $chunk = fread($socket, 513 - strlen($reply));
                if ($chunk === false || $chunk === '') {
                    throw new \RuntimeException('Scanner reply was incomplete.');
                }
                $reply .= $chunk;
                if (strlen($reply) > 512) {
                    return new FileScanResult('unavailable', 'scanner.reply_limit');
                }
            }
            $this->remaining($deadline);
            if ($reply === "stream: OK\0") {
                return new FileScanResult('clean', 'clamav.clean');
            }
            if (preg_match('/^stream: Heuristics\.(?:Limits\.Exceeded|Encrypted)[A-Za-z0-9_.-]* FOUND\x00$/D', $reply)) {
                return new FileScanResult('unavailable', 'scanner.incomplete_inspection');
            }
            if (preg_match('/^stream: [A-Za-z0-9_.!:-]{1,192} FOUND\x00$/D', $reply)) {
                return new FileScanResult('infected', 'clamav.infected');
            }

            return new FileScanResult('unavailable', 'scanner.invalid_reply');
        } catch (\Throwable $error) {
            return new FileScanResult('unavailable', $error instanceof ScannerTimeout || hrtime(true) / 1e9 >= $deadline ? 'scanner.timeout' : 'scanner.io_failure');
        } finally {
            restore_error_handler();
            if (is_resource($socket)) {
                fclose($socket);
            }
        }
    }

    private function write(#[\SensitiveParameter] mixed $socket, #[\SensitiveParameter] string $bytes, float $deadline): void
    {
        $offset = 0;
        while ($offset < strlen($bytes)) {
            $this->ready($socket, true, $deadline);
            $written = fwrite($socket, substr($bytes, $offset));
            if ($written === false || $written === 0) {
                throw new \RuntimeException('Scanner write failed.');
            }
            $offset += $written;
        }
    }

    private function ready(#[\SensitiveParameter] mixed $socket, bool $write, float $deadline): void
    {
        $remaining = $this->remaining($deadline);
        $read = $write ? [] : [$socket];
        $writable = $write ? [$socket] : [];
        $except = [];
        $seconds = (int) floor($remaining);
        $microseconds = (int) min(999999, max(1, ($remaining - $seconds) * 1000000));
        $ready = stream_select($read, $writable, $except, $seconds, $microseconds);
        if ($ready === 0) {
            throw new ScannerTimeout('Scanner I/O deadline expired.');
        }
        if ($ready !== 1) {
            throw new \RuntimeException('Scanner I/O deadline expired.');
        }
    }

    private function remaining(float $deadline): float
    {
        $remaining = $deadline - hrtime(true) / 1e9;
        if ($remaining <= 0) {
            throw new ScannerTimeout('Scanner deadline expired.');
        }

        return $remaining;
    }
}
