<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

/** Unlinked POSIX plaintext workspace: SIGKILL cannot leave a named temp file. */
final class PrivateExportWorkspace
{
    public static function open(): mixed
    {
        if (DIRECTORY_SEPARATOR !== '/') {
            throw new \RuntimeException('Private exports require a POSIX workspace.');
        }
        $stream = null;
        $path = null;
        $owned = null;
        try {
            $directory = realpath(sys_get_temp_dir());
            if ($directory === false) {
                throw new \RuntimeException('Temporary directory unavailable.');
            }
            $path = $directory.'/shield-export-'.bin2hex(random_bytes(16));
            // A normal exclusive stream has no later delete-on-close pathname:
            // closing it cannot remove a replacement created after unlink.
            $stream = fopen($path, 'x+b');
            if ($stream === false) {
                throw new \RuntimeException('Cannot create private export workspace.');
            }
            $owned = fstat($stream);
            if (! chmod($path, 0600)) {
                throw new \RuntimeException('Cannot secure private export workspace.');
            }
            $descriptor = fstat($stream);
            $entry = lstat($path);
            if ($descriptor === false || $entry === false || is_link($path) || $entry['ino'] !== $descriptor['ino'] || $entry['dev'] !== $descriptor['dev'] || ($descriptor['mode'] & 0170000) !== 0100000 || ($descriptor['mode'] & 0777) !== 0600 || $descriptor['nlink'] !== 1 || ! unlink($path)) {
                throw new \RuntimeException('Cannot unlink private export workspace.');
            }
            $path = null;
            $after = fstat($stream);
            if ($after === false || $after['nlink'] !== 0) {
                throw new \RuntimeException('Private export workspace remains linked.');
            }

            return $stream;
        } catch (\Throwable) {
            if (is_string($path) && is_array($owned)) {
                $entry = lstat($path);
                if (is_array($entry) && $entry['ino'] === $owned['ino'] && $entry['dev'] === $owned['dev']) {
                    unlink($path);
                }
            }
            if (is_resource($stream)) {
                fclose($stream);
            }
            throw new \RuntimeException('Private export workspace unavailable.');
        }
    }
}
