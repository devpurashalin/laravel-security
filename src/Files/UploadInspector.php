<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Files;

use DevpuraShalin\Security\Contracts\FileScanner;
use DevpuraShalin\Security\Contracts\RateLimiter;
use DevpuraShalin\Security\Contracts\UploadScanner;
use DevpuraShalin\Security\Data\FileInspection;
use DevpuraShalin\Security\Data\FileScanResult;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Services\OperationalReporter;
use Symfony\Component\HttpFoundation\File\UploadedFile;

final class UploadInspector
{
    public function __construct(private FilenamePolicy $names, private ImageInspector $images, private ArchiveInspector $archives, private OperationalReporter $reporter, private RateLimiter $limiter, private ?PdfInspector $pdf = null) {}

    public function inspect(#[\SensitiveParameter] UploadedFile $file, float $deadline, ?int $remainingBytes = null): FileInspection
    {
        $bytes = 0;
        $mime = 'unavailable';
        $stream = null;
        $lease = null;
        $scanner = new FileScanResult('unscanned', 'scanner.not_configured');
        $findings = [];
        set_error_handler(static function (): never {
            throw new \RuntimeException('Upload inspection I/O failed.');
        });
        try {
            if (! in_array(config('security.uploads.scanner_failure', 'manual_review'), ['manual_review', 'reject'], true) || ! is_bool(config('security.uploads.scanner_required', false)) || ! is_bool(config('security.uploads.clamav.enabled', false))) {
                throw new \InvalidArgumentException('Invalid explicit scanner failure policy.');
            }
            if (! is_finite($deadline)) {
                throw new \InvalidArgumentException('Invalid upload inspection deadline.');
            }
            $deadline = min($deadline, hrtime(true) / 1e9 + $this->limit('timeout', 10, 30));
            $maximum = $this->limit('max_bytes', 10485760, 104857600);
            if ($remainingBytes !== null) {
                if ($remainingBytes < 1) {
                    return $this->rejected('upload.total_bytes', 0, $mime, null, $scanner);
                }
                $maximum = min($maximum, $remainingBytes);
            }
            $pixels = $this->limit('image_pixels', 8000000, 16000000);
            $allowed = $this->allowed();
            $clientName = $file->getClientOriginalName();
            if (strlen($clientName) > 255) {
                return $this->rejected('upload.metadata', $bytes, $mime, null, $scanner);
            }
            $extension = strtolower(pathinfo($clientName, PATHINFO_EXTENSION));
            if (! $file->isValid() || ! $this->names->safe($file->getClientOriginalPath()) || ! isset($allowed[$extension]) || is_link($file->getPathname())) {
                return $this->rejected('upload.metadata', $bytes, $mime, null, $scanner);
            }
            $stream = fopen($file->getPathname(), 'rb');
            if ($stream === false || ! flock($stream, LOCK_SH | LOCK_NB)) {
                throw new \RuntimeException('Cannot open owned upload for bounded inspection.');
            }
            $stat = fstat($stream);
            if ($stat === false || ($stat['mode'] & 0170000) !== 0100000 || $stat['size'] > $maximum || $stat['size'] < 0) {
                return $this->rejected('upload.metadata', $bytes, $mime, null, $scanner);
            }
            $application = config('security.application');
            $prefixNamespace = config('security.prefix');
            if (! is_string($application) || strlen($application) > 256 || ! is_string($prefixNamespace) || strlen($prefixNamespace) > 128 || $deadline <= hrtime(true) / 1e9) {
                throw new \RuntimeException('Upload processing policy is unavailable.');
            }
            $permit = $this->limiter->consume('upload-processing:'.hash('sha256', json_encode([$application, $prefixNamespace], JSON_THROW_ON_ERROR)), [], $this->limit('concurrency', 2, 16), max(1, (int) ceil($deadline - hrtime(true) / 1e9) + 5));
            if (! $permit->allowed || $permit->lease === null) {
                throw new \RuntimeException('Bounded upload inspection capacity is unavailable.');
            }
            $lease = $permit->lease;
            $probe = new ContentProbe;
            $prefix = '';
            $hash = hash_init('sha256');
            while (! feof($stream)) {
                if (hrtime(true) / 1e9 >= $deadline) {
                    throw new ScannerTimeout('Upload inspection deadline expired.');
                }
                $chunk = fread($stream, min(65536, $maximum - $bytes + 1));
                if ($chunk === false || ($chunk === '' && ! feof($stream))) {
                    throw new \RuntimeException('Cannot read upload bytes.');
                }
                $bytes += strlen($chunk);
                if ($bytes > $maximum) {
                    return $this->rejected('upload.metadata', $bytes, $mime, null, $scanner);
                }
                if (strlen($prefix) < 8192) {
                    $prefix .= substr($chunk, 0, 8192 - strlen($prefix));
                }
                $probe->append($chunk, $extension === 'pdf');
                hash_update($hash, $chunk);
            }
            $digest = hash_final($hash);
            $after = fstat($stream);
            $pathStat = lstat($file->getPathname());
            if ($bytes !== $stat['size'] || $after === false || $pathStat === false || $after['size'] !== $stat['size'] || $pathStat['ino'] !== $stat['ino'] || $pathStat['dev'] !== $stat['dev'] || ($pathStat['mode'] & 0170000) !== 0100000) {
                throw new \RuntimeException('Upload changed during inspection.');
            }
            $mime = (new \finfo(FILEINFO_MIME_TYPE))->buffer($prefix);
            if (! is_string($mime) || ! in_array($mime, $allowed[$extension], true)) {
                $findings[] = $this->finding('upload.mime');
                $mime = is_string($mime) && preg_match('~^[a-z0-9.+-]+/[a-z0-9.+-]+$~D', $mime) ? $mime : 'unavailable';
            }
            if (! $this->signature($extension, $prefix)) {
                $findings[] = $this->finding('upload.signature');
            }
            if (ContentProbe::executable($prefix)) {
                $findings[] = $this->finding('upload.executable');
            }
            foreach ($probe->indicators() as $code) {
                $findings[] = new Finding($code, 'upload', 100, .95, 'files');
            }
            if (in_array($extension, ['png', 'jpg', 'jpeg', 'gif', 'webp'], true) || str_starts_with($mime, 'image/')) {
                $image = $this->images->inspect($file->getPathname(), $maximum, $pixels, $deadline - hrtime(true) / 1e9);
                if ($image === 'unavailable') {
                    throw new \RuntimeException('Required image structural inspection is unavailable.');
                }
                if ($image !== 'valid') {
                    $findings[] = $this->finding('upload.image');
                }
            }
            if ($extension === 'zip' || in_array($mime, ['application/zip', 'application/x-zip-compressed'], true)) {
                if (! class_exists(\ZipArchive::class)) {
                    throw new \RuntimeException('Required archive structural inspection is unavailable.');
                }
                if (! $this->archives->valid($file->getPathname(), $this->limit('archive_entries', 1000, 5000), $this->limit('archive_bytes', 104857600, 1073741824), $this->limit('archive_entry_bytes', 10485760, 104857600), $this->limit('archive_ratio', 100, 1000), $deadline)) {
                    $findings[] = $this->finding('upload.archive');
                }
            } elseif (ContentProbe::archive($prefix) || in_array($extension, ['tar', 'gz', 'bz2', 'xz', '7z', 'rar', 'zst', 'docx', 'xlsx', 'pptx', 'odt', 'ods'], true) || in_array($mime, ['application/x-tar', 'application/gzip', 'application/x-gzip', 'application/x-bzip2', 'application/x-xz', 'application/x-7z-compressed', 'application/vnd.rar', 'application/x-rar-compressed', 'application/zstd'], true)) {
                // Unqualified container formats cannot silently bypass ZIP checks.
                $findings[] = $this->finding('upload.archive_unsupported');
            }
            if (str_starts_with($prefix, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") || strncasecmp($prefix, '{\\rtf', 5) === 0 || in_array($mime, ['application/msword', 'application/vnd.ms-excel', 'application/vnd.ms-powerpoint', 'application/rtf', 'text/rtf', 'application/postscript'], true)) {
                $findings[] = $this->finding('upload.document_unsupported');
            }
            if (($extension === 'pdf' || $mime === 'application/pdf') && $findings === []) {
                $document = ($this->pdf ?? app(PdfInspector::class))->inspect($file->getPathname(), $deadline - hrtime(true) / 1e9);
                if ($document === 'unavailable') {
                    throw new \RuntimeException('Required document structural inspection is unavailable.');
                }
                if ($document !== 'valid') {
                    $findings[] = $this->finding('upload.document');
                }
            }
            if ($findings !== []) {
                return new FileInspection('rejected', $bytes, $mime, $digest, $scanner, $findings);
            }
            if (! rewind($stream)) {
                throw new \RuntimeException('Cannot rewind upload for scanning.');
            }
            $remaining = min(5, $deadline - hrtime(true) / 1e9);
            if ($remaining <= 0) {
                throw new ScannerTimeout('Upload inspection deadline expired.');
            }
            if (app()->bound(FileScanner::class)) {
                $scanner = app(FileScanner::class)->scan($stream, $maximum, $remaining);
            } elseif (config('security.uploads.clamav.enabled', false)) {
                $scanner = app(ClamAvScanner::class)->scan($stream, $maximum, $remaining);
            } elseif (app()->bound(UploadScanner::class)) {
                // Preserve the original trusted extension contract and its verdict.
                $legacy = app(UploadScanner::class)->scan($file);
                $scanner = new FileScanResult($legacy === null ? 'clean' : 'infected', $legacy === null ? 'legacy.clean' : 'legacy.infected');
            }
            if (hrtime(true) / 1e9 >= $deadline) {
                $scanner = new FileScanResult('unavailable', 'scanner.timeout');
            }
            if ($scanner->status === 'infected') {
                return new FileInspection('rejected', $bytes, $mime, $digest, $scanner, [new Finding('upload.malware', 'malware', 100, 1, 'files', true)]);
            }
            if ($scanner->status === 'unavailable' || ($scanner->status === 'unscanned' && (config('security.uploads.scanner_required', false) || config('security.uploads.clamav.enabled', false) || app()->bound(FileScanner::class)))) {
                $this->reporter->error('uploads.scanner_unavailable', new \RuntimeException('A complete required scan verdict was unavailable.'));

                return new FileInspection($this->failureState(), $bytes, $mime, $digest, $scanner, [$this->finding('upload.scanner_unavailable')]);
            }

            return new FileInspection('approved', $bytes, $mime, $digest, $scanner, []);
        } catch (\Throwable $error) {
            $this->reporter->error('uploads.inspection_unavailable', $error);

            return new FileInspection($this->failureState(), $bytes, $mime, null, new FileScanResult('unavailable', 'inspection.unavailable'), [$this->finding('upload.inspection_unavailable')]);
        } finally {
            restore_error_handler();
            if (is_resource($stream)) {
                fclose($stream);
            }
            if ($lease !== null) {
                try {
                    $this->limiter->release($lease);
                } catch (\Throwable $error) {
                    // Expiring owner capabilities bound recovery after a release
                    // outage; retain the completed inspection and report the fault.
                    $this->reporter->error('uploads.permit_release_unavailable', $error);
                }
            }
        }
    }

    private function failureState(): string
    {
        return config('security.uploads.scanner_failure', 'manual_review') === 'reject' ? 'rejected' : 'manual_review';
    }

    private function finding(string $code): Finding
    {
        return new Finding($code, 'upload', 100, 1, 'files', true);
    }

    private function rejected(string $code, int $bytes, string $mime, ?string $digest, FileScanResult $scanner): FileInspection
    {
        return new FileInspection('rejected', $bytes, $mime, $digest, $scanner, [$this->finding($code)]);
    }

    private function signature(string $extension, #[\SensitiveParameter] string $prefix): bool
    {
        return match ($extension) {
            'png' => str_starts_with($prefix, "\x89PNG\r\n\x1a\n"),
            'jpg', 'jpeg' => str_starts_with($prefix, "\xff\xd8\xff"),
            'gif' => str_starts_with($prefix, 'GIF87a') || str_starts_with($prefix, 'GIF89a'),
            'webp' => str_starts_with($prefix, 'RIFF') && substr($prefix, 8, 4) === 'WEBP',
            'pdf' => str_starts_with($prefix, '%PDF-'),
            'zip' => str_starts_with($prefix, "PK\x03\x04") || str_starts_with($prefix, "PK\x05\x06"),
            default => true,
        };
    }

    private function allowed(): array
    {
        $allowed = config('security.uploads.allowed');
        if (! is_array($allowed) || count($allowed) > 64) {
            throw new \InvalidArgumentException('Invalid upload allowlist.');
        }
        foreach ($allowed as $extension => $mimes) {
            if (! is_string($extension) || ! preg_match('/^[a-z0-9]{1,12}$/D', $extension) || ! is_array($mimes) || $mimes === [] || count($mimes) > 16) {
                throw new \InvalidArgumentException('Invalid upload type configuration.');
            }
            foreach ($mimes as $mime) {
                if (! is_string($mime) || strlen($mime) > 128 || ! preg_match('~^[a-z0-9.+-]+/[a-z0-9.+-]+$~D', $mime)) {
                    throw new \InvalidArgumentException('Invalid upload MIME policy.');
                }
            }
        }

        return $allowed;
    }

    private function limit(string $name, int $default, int $maximum): int
    {
        $value = config('security.uploads.'.$name, $default);
        if (! is_int($value) || $value < ($name === 'archive_entries' ? 0 : 1) || $value > $maximum) {
            throw new \InvalidArgumentException('Invalid bounded upload policy.');
        }

        return $value;
    }
}
