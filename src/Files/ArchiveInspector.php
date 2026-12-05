<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Files;

/** Does not extract files. Checks actual decompressed bytes and CRC by entry index. */
final class ArchiveInspector
{
    public function __construct(private FilenamePolicy $names) {}

    public function valid(#[\SensitiveParameter] string $path, int $entries, int $totalBytes, int $entryBytes, int $ratio, float $deadline): bool
    {
        if (! class_exists(\ZipArchive::class) || $entries < 1 || $entries > 5000 || $totalBytes < 1 || $totalBytes > 1073741824 || $entryBytes < 1 || $entryBytes > 104857600 || $ratio < 1 || $ratio > 1000) {
            return false;
        }
        $zip = new \ZipArchive;
        $opened = false;
        set_error_handler(static function (): never {
            throw new \RuntimeException('Archive inspection emitted a warning.');
        });
        try {
            $opened = $zip->open($path, \ZipArchive::RDONLY | \ZipArchive::CHECKCONS) === true;
            if (! $opened || $zip->numFiles > $entries) {
                return false;
            }
            $seen = [];
            $total = 0;
            for ($index = 0; $index < $zip->numFiles; $index++) {
                if (hrtime(true) / 1e9 >= $deadline) {
                    return false;
                }
                $stat = $zip->statIndex($index);
                if (! is_array($stat) || ! $this->names->safe($stat['name'], true) || $stat['size'] < 0 || $stat['size'] > $entryBytes || $stat['comp_size'] < 0 || $stat['encryption_method'] !== 0 || $ratio < $stat['size'] / max(1, $stat['comp_size']) || preg_match('/\.(?:zip|tar|gz|bz2|xz|7z|rar|zst|cab|iso|jar|war)$/i', $stat['name']) || preg_match('~(?:^|/)(?:vbaProject\.bin|embeddings)(?:/|$)~i', $stat['name'])) {
                    return false;
                }
                $canonical = strtolower(rtrim($stat['name'], '/'));
                if (isset($seen[$canonical])) {
                    return false;
                }
                $seen[$canonical] = true;
                if (! $zip->getExternalAttributesIndex($index, $system, $attributes)) {
                    return false;
                }
                $kind = ($attributes >> 16) & 0170000;
                if (! in_array($kind, [0, 0100000, 0040000], true)) {
                    return false;
                }
                if (str_ends_with($stat['name'], '/')) {
                    if ($stat['size'] !== 0) {
                        return false;
                    }

                    continue;
                }
                $stream = $zip->getStreamIndex($index);
                if ($stream === false) {
                    return false;
                }
                try {
                    $actual = 0;
                    $prefix = '';
                    $probe = new ContentProbe;
                    $crc = hash_init('crc32b');
                    while (! feof($stream)) {
                        if (hrtime(true) / 1e9 >= $deadline) {
                            return false;
                        }
                        $chunk = fread($stream, min(65536, $entryBytes - $actual + 1, $totalBytes - $total + 1));
                        if ($chunk === false || ($chunk === '' && ! feof($stream))) {
                            return false;
                        }
                        $actual += strlen($chunk);
                        $total += strlen($chunk);
                        if ($actual > $entryBytes || $total > $totalBytes) {
                            return false;
                        }
                        $prefix = substr($prefix.$chunk, 0, 32);
                        if (ContentProbe::archive($prefix) || ContentProbe::executable($prefix)) {
                            return false;
                        }
                        $probe->append($chunk, str_starts_with($prefix, '%PDF-'));
                        if ($probe->indicators() !== []) {
                            return false;
                        }
                        hash_update($crc, $chunk);
                    }
                    if ($actual !== $stat['size'] || hash_final($crc) !== sprintf('%08x', $stat['crc'])) {
                        return false;
                    }
                } finally {
                    fclose($stream);
                }
            }

            return true;
        } catch (\Throwable) {
            return false;
        } finally {
            restore_error_handler();
            if ($opened) {
                $zip->close();
            }
        }
    }
}
