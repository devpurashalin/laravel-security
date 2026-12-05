<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Detectors;

use DevpuraShalin\Security\Contracts\Detector;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Files\UploadInspector;
use Symfony\Component\HttpFoundation\File\UploadedFile;

final class UploadDetector implements Detector
{
    public function inspect(RequestContext $context): iterable
    {
        if (! config('security.uploads.enabled')) {
            return;
        }
        $maximum = $this->limit('max_files', 10, 50);
        $totalMaximum = $this->limit('max_total_bytes', 52428800, 1073741824);
        $seconds = $this->limit('timeout', 10, 30);
        $deadline = hrtime(true) / 1e9 + $seconds;
        $stack = [[$context->request->files->all(), 0]];
        $files = [];
        $nodes = 0;
        while ($stack !== []) {
            [$value, $depth] = array_pop($stack);
            if (++$nodes > 2048 || $depth > 16) {
                yield new Finding('upload.structure', 'upload', 100, 1, 'files', true);

                return;
            }
            if (is_array($value)) {
                foreach ($value as $child) {
                    if (count($stack) + $nodes >= 2048) {
                        yield new Finding('upload.structure', 'upload', 100, 1, 'files', true);

                        return;
                    }
                    $stack[] = [$child, $depth + 1];
                }
            } elseif ($value instanceof UploadedFile) {
                $files[] = $value;
                if (count($files) > $maximum) {
                    yield new Finding('upload.count', 'upload', 100, 1, 'files', true);

                    return;
                }
            } elseif ($value !== null) {
                yield new Finding('upload.structure', 'upload', 100, 1, 'files', true);

                return;
            }
        }
        $total = 0;
        foreach ($files as $file) {
            // Known-size admission precedes expensive work; actual bytes are also bounded.
            $size = $file->getSize();
            if (! is_int($size) || $size < 0 || $size > $totalMaximum - $total) {
                yield new Finding('upload.total_bytes', 'upload', 100, 1, 'files', true);

                return;
            }
            $inspection = app(UploadInspector::class)->inspect($file, $deadline, $totalMaximum - $total);
            $total += max($size, $inspection->bytes);
            if ($inspection->status === 'manual_review' || $inspection->scanner->status === 'unavailable' || in_array('upload.scanner_unavailable', array_column($inspection->findings, 'rule'), true)) {
                // Infrastructure failure is not a malware/risk accusation.
                throw new ControlUnavailable('upload_inspection');
            }
            yield from $inspection->findings;
        }
    }

    private function limit(string $name, int $default, int $maximum): int
    {
        $value = config('security.uploads.'.$name, $default);
        if (! is_int($value) || $value < 1 || $value > $maximum) {
            throw new ControlUnavailable('upload_policy');
        }

        return $value;
    }
}
