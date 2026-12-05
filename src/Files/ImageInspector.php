<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Files;

use DevpuraShalin\Security\Contracts\TimedProcessRunner;
use Symfony\Component\Process\PhpExecutableFinder;

final class ImageInspector
{
    public function __construct(private TimedProcessRunner $runner) {}

    /** Native decoding is resource isolation, not a sandbox against compromised codecs. */
    public function inspect(#[\SensitiveParameter] string $path, int $maximumBytes, int $maximumPixels, float $remaining): string
    {
        if ($remaining <= 0) {
            return 'unavailable';
        }
        $php = (new PhpExecutableFinder)->find(false);
        if ($php === false) {
            return 'unavailable';
        }
        $arguments = [$php, '-n', '-d', 'memory_limit=64M', '-d', 'allow_url_fopen=0'];
        // Shared GD builds need an explicit trusted extension; statically compiled
        // builds already expose GD under -n. No host php.ini/prepend is loaded.
        foreach (['gd.so', 'php_gd.dll'] as $filename) {
            $extension = rtrim((string) ini_get('extension_dir'), DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR.$filename;
            if (is_file($extension) && is_readable($extension)) {
                array_push($arguments, '-d', 'extension='.$extension);
                break;
            }
        }
        array_push($arguments, __DIR__.'/../../resources/image-worker.php', $path, (string) $maximumBytes, (string) $maximumPixels);
        try {
            $result = $this->runner->runTimed($arguments, dirname(__DIR__, 2), min(2, $remaining), 4096);
            if ($result['exit_code'] === 2) {
                return 'invalid';
            }
            if ($result['exit_code'] !== 0 || $result['stderr'] !== '') {
                return 'unavailable';
            }
            $size = json_decode($result['output'], true, 8, JSON_THROW_ON_ERROR);

            return is_array($size) && count($size) === 3 && is_int($size['width'] ?? null) && $size['width'] > 0 && $size['width'] <= 16384 && is_int($size['height'] ?? null) && $size['height'] > 0 && $size['height'] <= 16384 && $maximumPixels >= $size['width'] * $size['height'] && in_array($size['type'] ?? null, [IMAGETYPE_JPEG, IMAGETYPE_PNG, IMAGETYPE_GIF, IMAGETYPE_WEBP], true) ? 'valid' : 'unavailable';
        } catch (\Throwable) {
            return 'unavailable';
        }
    }
}
