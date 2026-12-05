<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\FileScanner;
use DevpuraShalin\Security\Data\FileScanResult;
use DevpuraShalin\Security\Files\FilenamePolicy;
use DevpuraShalin\Security\Files\UploadInspector;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\DataProvider;

final class UploadPipelineTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        Route::post('/upload', fn () => 'host-handled');
    }

    public static function unsafeNames(): array
    {
        return array_map(fn ($name) => [$name], ['../image.png', 'dir/image.png', 'dir\\image.png', 'photo.php.png', 'photo.png.php', 'photo.svg', 'CON.png', 'lpt1.txt', 'photo.png:script.php', 'photo.png.', 'photo.png ', '.hidden.png', "photo\0.png", "photo\u{202e}gnp.exe", "bad\xff.png"]);
    }

    #[DataProvider('unsafeNames')]
    public function test_ambiguous_and_executable_names_are_not_approved(string $name): void
    {
        self::assertFalse((new FilenamePolicy)->safe($name));
    }

    public function test_valid_image_is_actually_decoded_and_receipt_does_not_claim_antivirus_scanning(): void
    {
        $file = UploadedFile::fake()->image('photo.png', 4, 5);
        $result = app(UploadInspector::class)->inspect($file, hrtime(true) / 1e9 + 5);
        self::assertSame('approved', $result->status);
        self::assertSame('image/png', $result->mime);
        self::assertSame('unscanned', $result->scanner->status);
        self::assertSame(filesize($file->getPathname()), $result->bytes);
        self::assertSame(hash_file('sha256', $file->getPathname()), $result->digest);
        self::assertSame([], $result->findings);
    }

    public function test_truncated_and_excessive_dimension_images_are_rejected_before_approval(): void
    {
        $original = UploadedFile::fake()->image('photo.png', 2, 2);
        $bytes = file_get_contents($original->getPathname());
        $truncated = UploadedFile::fake()->createWithContent('truncated.png', substr($bytes, 0, 33));
        $result = app(UploadInspector::class)->inspect($truncated, hrtime(true) / 1e9 + 5);
        self::assertSame('rejected', $result->status);
        self::assertContains('upload.image', array_column($result->findings, 'rule'));
        $header = pack('NN', 9000, 9000).substr($bytes, 24, 5);
        $oversized = substr($bytes, 0, 16).$header.hex2bin(hash('crc32b', 'IHDR'.$header)).substr($bytes, 33);
        $file = UploadedFile::fake()->createWithContent('pixels.png', $oversized);
        $started = hrtime(true);
        $result = app(UploadInspector::class)->inspect($file, hrtime(true) / 1e9 + 5);
        self::assertSame('rejected', $result->status);
        self::assertContains('upload.image', array_column($result->findings, 'rule'));
        self::assertLessThan(2, (hrtime(true) - $started) / 1e9);
    }

    public function test_executable_indicators_beyond_the_initial_header_and_across_chunks_are_seen(): void
    {
        config(['security.uploads.allowed' => ['txt' => ['text/plain']]]);
        $file = UploadedFile::fake()->createWithContent('notes.txt', str_repeat('A', 65533).'<?php echo "indicator";');
        $result = app(UploadInspector::class)->inspect($file, hrtime(true) / 1e9 + 5);
        self::assertSame('rejected', $result->status);
        self::assertContains('upload.executable_content', array_column($result->findings, 'rule'));
    }

    public function test_file_budget_uses_actual_bytes_and_the_remaining_request_budget(): void
    {
        config(['security.uploads.allowed' => ['txt' => ['text/plain']], 'security.uploads.max_bytes' => 100]);
        $file = UploadedFile::fake()->createWithContent('notes.txt', str_repeat('safe', 10));
        self::assertSame('approved', app(UploadInspector::class)->inspect($file, hrtime(true) / 1e9 + 5)->status);
        self::assertSame('rejected', app(UploadInspector::class)->inspect($file, hrtime(true) / 1e9 + 5, 20)->status);
        self::assertSame('rejected', app(UploadInspector::class)->inspect($file, hrtime(true) / 1e9 + 5, 0)->status);
        config(['security.uploads.max_bytes' => 20]);
        self::assertSame('rejected', app(UploadInspector::class)->inspect($file, hrtime(true) / 1e9 + 5)->status);
    }

    public function test_aggregate_byte_budget_is_enforced_before_the_host_receives_files(): void
    {
        config(['security.mode' => 'protect', 'security.uploads.allowed' => ['txt' => ['text/plain']], 'security.uploads.max_total_bytes' => 12]);
        $this->post('/upload', ['files' => [UploadedFile::fake()->createWithContent('a.txt', 'safe one'), UploadedFile::fake()->createWithContent('b.txt', 'safe two')]])->assertForbidden();
    }

    public function test_required_but_unconfigured_scanner_cannot_approve_a_file(): void
    {
        config(['security.uploads.scanner_required' => true]);
        $file = UploadedFile::fake()->image('photo.png');
        $result = app(UploadInspector::class)->inspect($file, hrtime(true) / 1e9 + 5);
        self::assertSame('manual_review', $result->status);
        self::assertSame('unscanned', $result->scanner->status);
        self::assertContains('upload.scanner_unavailable', array_column($result->findings, 'rule'));
    }

    public function test_scanner_outage_does_not_accuse_the_identity_of_malware_or_create_a_restriction(): void
    {
        config(['security.mode' => 'protect', 'security.firewall.auto_block' => true, 'security.firewall.violations' => 1, 'security.incidents.driver' => 'database']);
        $this->app->bind(FileScanner::class, fn () => new class implements FileScanner
        {
            public function scan(mixed $stream, int $maximumBytes, float $timeout): FileScanResult
            {
                return new FileScanResult('unavailable', 'scanner.timeout');
            }
        });
        $this->post('/upload', ['file' => UploadedFile::fake()->image('photo.png')])->assertStatus(503);
        self::assertSame(0, DB::table('security_firewall_rules')->count());
        foreach (DB::table('security_incidents')->pluck('payload') as $payload) {
            self::assertStringNotContainsString('upload.malware', $payload);
        }
        config(['security.mode' => 'monitor']);
        $this->post('/upload', ['file' => UploadedFile::fake()->image('photo.png')])->assertOk();
    }

    public function test_typed_scanner_receives_exact_stream_bytes_without_original_filename_metadata(): void
    {
        config(['security.uploads.allowed' => ['txt' => ['text/plain']]]);
        $scanner = new class implements FileScanner
        {
            public string $digest = '';

            public function scan(mixed $stream, int $maximumBytes, float $timeout): FileScanResult
            {
                $this->digest = hash('sha256', stream_get_contents($stream));

                return new FileScanResult('clean', 'custom.clean');
            }
        };
        $this->app->instance(FileScanner::class, $scanner);
        $result = app(UploadInspector::class)->inspect(UploadedFile::fake()->createWithContent('private-name.txt', 'controlled stream'), hrtime(true) / 1e9 + 5);
        self::assertSame('approved', $result->status);
        self::assertSame('clean', $result->scanner->status);
        self::assertSame(hash('sha256', 'controlled stream'), $scanner->digest);
        self::assertStringNotContainsString('private-name', json_encode($result));
    }
}
