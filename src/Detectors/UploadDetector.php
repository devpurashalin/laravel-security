<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Detectors;

use DevpuraShalin\Security\Contracts\Detector;
use DevpuraShalin\Security\Contracts\UploadScanner;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\RequestContext;
use Symfony\Component\HttpFoundation\File\UploadedFile;

final class UploadDetector implements Detector
{
    public function inspect(RequestContext $context): iterable
    {
        if (! config('security.uploads.enabled')) {
            return;
        }
        $files = [];
        $all = $context->request->files->all();
        array_walk_recursive($all, function ($file) use (&$files) {
            if ($file instanceof UploadedFile) {
                $files[] = $file;
            }
        });
        if (count($files) > config('security.uploads.max_files')) {
            yield new Finding('upload.count', 'upload', 100, 1, 'files', true);

            return;
        }
        foreach ($files as $file) {
            $name = $file->getClientOriginalName();
            $extension = strtolower(pathinfo($name, PATHINFO_EXTENSION));
            $allowed = config('security.uploads.allowed');
            if (! $file->isValid() || $file->getSize() > config('security.uploads.max_bytes') || ! isset($allowed[$extension]) || preg_match('/[\x00-\x1f\\\\\/]|\.(?:php[0-9]?|phtml|phar|exe|sh)(?:\.|$)/i', $name)) {
                yield new Finding('upload.metadata', 'upload', 100, 1, 'files', true);

                continue;
            }
            if (! in_array((new \finfo(FILEINFO_MIME_TYPE))->file($file->getPathname()), $allowed[$extension])) {
                yield new Finding('upload.mime', 'upload', 100, 1, 'files', true);
            }
            $handle = fopen($file->getPathname(), 'rb');
            if ($handle === false) {
                throw new \RuntimeException('Cannot read upload signature.');
            }
            try {
                $magic = fread($handle, 16);
            } finally {
                fclose($handle);
            }
            $signature = match ($extension) {
                'png' => str_starts_with($magic, "\x89PNG\r\n\x1a\n"), 'jpg','jpeg' => str_starts_with($magic, "\xff\xd8\xff"), 'pdf' => str_starts_with($magic, '%PDF-'), default => true
            };
            if (! $signature) {
                yield new Finding('upload.signature', 'upload', 100, 1, 'files', true);
            }
            if ($extension === 'zip') {
                if (! class_exists(\ZipArchive::class)) {
                    yield new Finding('upload.archive_unavailable', 'upload', 100, 1, 'files', true);

                    continue;
                }
                $zip = new \ZipArchive;
                if ($zip->open($file->getPathname()) !== true) {
                    yield new Finding('upload.archive_invalid', 'upload', 100, 1, 'files', true);

                    continue;
                }
                try {
                    $unsafe = $zip->numFiles > config('security.uploads.archive_entries');
                    $total = 0;
                    for ($i = 0; $i < min($zip->numFiles, (int) config('security.uploads.archive_entries')); $i++) {
                        $stat = $zip->statIndex($i);
                        if ($stat === false) {
                            $unsafe = true;
                            break;
                        }
                        $total += $stat['size'];
                        $zip->getExternalAttributesIndex($i, $opsys, $attributes);
                        if ((($attributes >> 16) & 0170000) === 0120000) {
                            $unsafe = true;
                            break;
                        }
                        $name = str_replace('\\', '/', $stat['name']);
                        if ($total > config('security.uploads.archive_bytes') || str_contains($name, '../') || str_starts_with($name, '/') || str_contains($name, ':') || preg_match('/\.(?:php[0-9]?|phtml|phar|exe|sh|zip|tar|gz)$/i', $name)) {
                            $unsafe = true;
                            break;
                        }
                    }
                    if ($unsafe) {
                        yield new Finding('upload.archive', 'upload', 100, 1, 'files', true);
                    }
                } finally {
                    $zip->close();
                }
            }
            if (app()->bound(UploadScanner::class) && app(UploadScanner::class)->scan($file) !== null) {
                yield new Finding('upload.malware', 'malware', 100, 1, 'files', true);
            }
        }
    }
}
