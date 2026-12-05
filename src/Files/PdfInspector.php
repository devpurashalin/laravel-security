<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Files;

use DevpuraShalin\Security\Contracts\TimedProcessRunner;
use Symfony\Component\Process\PhpExecutableFinder;

final class PdfInspector
{
    public function __construct(private TimedProcessRunner $runner, private PdfStructurePolicy $policy) {}

    public function inspect(#[\SensitiveParameter] string $path, float $remaining): string
    {
        $deadline = hrtime(true) / 1e9 + min(5, $remaining);
        set_error_handler(static function (): never {
            throw new \RuntimeException('PDF runtime I/O failed.');
        });
        try {
            $binary = config('security.uploads.pdf.binary', '/usr/bin/qpdf');
            $expected = config('security.uploads.pdf.binary_sha256');
            $objects = $this->limit('max_objects', 1000, 2000);
            $pages = $this->limit('max_pages', 100, 500);
            $decoded = $this->limit('max_decoded_bytes', 524288, 524288);
            $pixels = config('security.uploads.image_pixels', 8000000);
            $php = (new PhpExecutableFinder)->find(false);
            if (! is_finite($remaining) || $remaining <= 0 || ! is_string($binary) || strlen($binary) > 4096 || ! str_starts_with($binary, '/') || ! is_file($binary) || ! is_readable($binary) || ! is_executable($binary) || ! is_string($expected) || ! preg_match('/^[a-f0-9]{64}$/D', $expected) || ! is_int($pixels) || $pixels < 1 || $pixels > 16000000 || $php === false) {
                return 'unavailable';
            }
            $binary = realpath($binary);
            if ($binary === false) {
                return 'unavailable';
            }
            $size = filesize($binary);
            $actual = $size !== false && $size > 0 && $size <= 67108864 ? hash_file('sha256', $binary) : false;
            if (! is_string($actual) || ! hash_equals($expected, $actual)) {
                return 'unavailable';
            }
            $arguments = [$php, '-n', '-d', 'memory_limit=32M'];
            foreach (['posix', 'pcntl'] as $extension) {
                $library = rtrim((string) ini_get('extension_dir'), DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR.$extension.'.so';
                if (is_file($library)) {
                    array_push($arguments, '-d', 'extension='.$library);
                }
            }
            array_push($arguments, __DIR__.'/../../resources/pdf-worker.php', $binary, $path, $expected);
            $version = $this->run($arguments, 'version', $deadline, 4096);
            if ($version['exit_code'] !== 0 || $version['stderr'] !== '' || ! preg_match('/^qpdf version ([0-9]+\.[0-9]+\.[0-9]+)\n/', $version['output'], $matches) || version_compare($matches[1], '12.4.2', '<')) {
                return 'unavailable';
            }
            $check = $this->run($arguments, 'check', $deadline, 8192);
            if ($check['exit_code'] !== 0 || $check['stderr'] !== '') {
                $resourceFailure = preg_match('/bad_alloc|memory|resource|permission|denied|cannot open|no such file|unknown option|unrecognized argument/i', $check['stderr']);

                return ! $resourceFailure && in_array($check['exit_code'], [2, 3], true) && preg_match('/damaged|invalid password|unable to find|xref|trailer|unexpected eof/i', $check['stderr']) ? 'invalid' : 'unavailable';
            }
            $json = $this->run($arguments, 'json', $deadline, 1048576);
            if ($json['exit_code'] !== 0 || $json['stderr'] !== '') {
                return 'unavailable';
            }
            $document = json_decode($json['output'], true, 40, JSON_THROW_ON_ERROR);

            return is_array($document) && $this->policy->valid($document, $objects, $pages, $decoded, $pixels) ? 'valid' : 'invalid';
        } catch (\Throwable) {
            return 'unavailable';
        } finally {
            restore_error_handler();
        }
    }

    private function run(array $arguments, string $operation, float $deadline, int $outputLimit): array
    {
        $remaining = $deadline - hrtime(true) / 1e9;
        if ($remaining <= 0) {
            throw new ScannerTimeout('PDF inspection deadline expired.');
        }

        return $this->runner->runTimed([...$arguments, $operation], dirname(__DIR__, 2), $remaining, $outputLimit);
    }

    private function limit(string $key, int $default, int $maximum): int
    {
        $value = config('security.uploads.pdf.'.$key, $default);
        if (! is_int($value) || $value < 1 || $value > $maximum) {
            throw new \InvalidArgumentException('Invalid bounded document policy.');
        }

        return $value;
    }
}
