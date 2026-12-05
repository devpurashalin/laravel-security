<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\FileScanner;
use DevpuraShalin\Security\Contracts\RateLimiter;
use DevpuraShalin\Security\Contracts\TimedProcessRunner;
use DevpuraShalin\Security\Data\FileScanResult;
use DevpuraShalin\Security\Data\RateLimitResult;
use DevpuraShalin\Security\Files\UploadInspector;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Http\UploadedFile;

final class UploadFailureTest extends TestCase
{
    public function test_allowed_alias_cannot_bypass_image_decoding_or_unsupported_document_rejection(): void
    {
        $image = UploadedFile::fake()->image('owned.png', 4, 5);
        $truncated = substr(file_get_contents($image->getPathname()), 0, 32);
        config(['security.uploads.allowed' => ['dat' => ['image/png']]]);
        $result = app(UploadInspector::class)->inspect(UploadedFile::fake()->createWithContent('owned.dat', $truncated), hrtime(true) / 1e9 + 5);
        self::assertSame('rejected', $result->status);
        self::assertContains('upload.image', array_column($result->findings, 'rule'));
        foreach (["\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1".str_repeat("\0", 512), '{\\rtf1\\ansi controlled fixture}'] as $bytes) {
            $mime = (new \finfo(FILEINFO_MIME_TYPE))->buffer($bytes);
            config(['security.uploads.allowed' => ['dat' => [$mime]]]);
            $result = app(UploadInspector::class)->inspect(UploadedFile::fake()->createWithContent('owned.dat', $bytes), hrtime(true) / 1e9 + 5);
            self::assertSame('rejected', $result->status);
            self::assertContains('upload.document_unsupported', array_column($result->findings, 'rule'));
        }
    }

    public function test_invalid_policy_types_and_bounds_fail_closed_before_content_approval(): void
    {
        $original = config('security.uploads');
        $file = UploadedFile::fake()->image('photo.png');
        foreach (['scanner_failure' => 'allow', 'scanner_required' => 'false', 'clamav.enabled' => 1,
            'timeout' => 0, 'max_bytes' => PHP_INT_MAX, 'image_pixels' => -1,
            'allowed' => 'png'] as $key => $value) {
            config(['security.uploads' => $original, 'security.uploads.'.$key => $value]);
            $result = app(UploadInspector::class)->inspect($file, hrtime(true) / 1e9 + 5);
            self::assertSame('manual_review', $result->status);
            self::assertSame('unavailable', $result->scanner->status);
        }
        foreach ([['PNG' => ['image/png']], ['png' => []], ['png' => 'image/png']] as $allowed) {
            config(['security.uploads' => $original, 'security.uploads.allowed' => $allowed]);
            self::assertSame('manual_review', app(UploadInspector::class)->inspect($file, hrtime(true) / 1e9 + 5)->status);
        }
    }

    public function test_overlong_metadata_and_executable_magic_are_rejected(): void
    {
        config(['security.uploads.allowed' => ['txt' => ['text/plain']]]);
        $inspector = app(UploadInspector::class);
        $result = $inspector->inspect(UploadedFile::fake()->createWithContent(str_repeat('a', 256).'.txt', 'owned'), hrtime(true) / 1e9 + 5);
        self::assertSame('rejected', $result->status);
        self::assertNull($result->digest);
        $result = $inspector->inspect(UploadedFile::fake()->createWithContent('fixture.txt', "\x7fELF".str_repeat('x', 80)), hrtime(true) / 1e9 + 5);
        self::assertSame('rejected', $result->status);
        self::assertContains('upload.executable', array_column($result->findings, 'rule'));
    }

    public function test_exhausted_shared_processing_capacity_prevents_scanner_execution(): void
    {
        $this->app->bind(RateLimiter::class, fn () => new class implements RateLimiter
        {
            public function consume(string $subject, array $windows, int $concurrency = 0, int $leaseSeconds = 120): RateLimitResult
            {
                return new RateLimitResult(false, 1, 0, null, 'concurrency');
            }

            public function release(array $lease): void {}

            public function renew(array $lease, int $seconds): bool
            {
                return false;
            }
        });
        $scanner = new class implements FileScanner
        {
            public int $calls = 0;

            public function scan(mixed $stream, int $maximumBytes, float $timeout): FileScanResult
            {
                $this->calls++;

                return new FileScanResult('clean', 'custom.clean');
            }
        };
        $this->app->instance(FileScanner::class, $scanner);
        $result = app(UploadInspector::class)->inspect(UploadedFile::fake()->image('photo.png'), hrtime(true) / 1e9 + 5);
        self::assertSame('manual_review', $result->status);
        self::assertSame('unavailable', $result->scanner->status);
        self::assertSame(0, $scanner->calls);
    }

    public function test_decoder_failure_is_not_reported_as_malware_or_a_structurally_valid_image(): void
    {
        $this->app->bind(TimedProcessRunner::class, fn () => new class implements TimedProcessRunner
        {
            public function run(array $arguments, string $directory, int $timeout): array
            {
                throw new \LogicException('The bounded extension must be used.');
            }

            public function runTimed(array $arguments, string $directory, float $timeout, int $outputLimit = 65536): array
            {
                return ['exit_code' => 3, 'output' => '', 'stderr' => 'Image decoder extension unavailable.'];
            }
        });
        $result = app(UploadInspector::class)->inspect(UploadedFile::fake()->image('photo.png'), hrtime(true) / 1e9 + 5);
        self::assertSame('manual_review', $result->status);
        self::assertSame('unavailable', $result->scanner->status);
        self::assertNotContains('upload.malware', array_column($result->findings, 'rule'));
    }

    public function test_invalid_deadlines_and_type_policies_never_produce_approval(): void
    {
        $file = UploadedFile::fake()->image('photo.png');
        $inspector = app(UploadInspector::class);
        foreach ([NAN, INF, hrtime(true) / 1e9 - 1] as $deadline) {
            self::assertSame('manual_review', $inspector->inspect($file, $deadline)->status);
        }
        config(['security.uploads.allowed' => ['png' => ['invalid-mime']]]);
        self::assertSame('manual_review', $inspector->inspect($file, hrtime(true) / 1e9 + 5)->status);
    }

    public function test_a_configured_provider_cannot_return_unscanned_and_silently_approve(): void
    {
        $this->app->bind(FileScanner::class, fn () => new class implements FileScanner
        {
            public function scan(mixed $stream, int $maximumBytes, float $timeout): FileScanResult
            {
                return new FileScanResult('unscanned', 'custom.unsupported');
            }
        });
        $result = app(UploadInspector::class)->inspect(UploadedFile::fake()->image('photo.png'), hrtime(true) / 1e9 + 5);
        self::assertSame('manual_review', $result->status);
        self::assertSame('unscanned', $result->scanner->status);
    }

    public function test_invalid_upload_and_symbolic_link_are_not_followed(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'shield-invalid-upload');
        $link = $path.'-link';
        try {
            file_put_contents($path, 'owned fixture');
            $invalid = new \Symfony\Component\HttpFoundation\File\UploadedFile($path, 'photo.png', null, UPLOAD_ERR_PARTIAL, true);
            self::assertSame('rejected', app(UploadInspector::class)->inspect($invalid, hrtime(true) / 1e9 + 5)->status);
            symlink($path, $link);
            $linked = new \Symfony\Component\HttpFoundation\File\UploadedFile($link, 'photo.png', null, UPLOAD_ERR_OK, true);
            $result = app(UploadInspector::class)->inspect($linked, hrtime(true) / 1e9 + 5);
            self::assertSame('rejected', $result->status);
            self::assertNull($result->digest);
        } finally {
            if (is_link($link)) {
                unlink($link);
            }
            unlink($path);
        }
    }
}
