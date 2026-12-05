<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\RateLimiter;
use DevpuraShalin\Security\Files\ArchiveInspector;
use DevpuraShalin\Security\Files\FilenamePolicy;
use DevpuraShalin\Security\Files\ImageInspector;
use DevpuraShalin\Security\Files\PdfInspector;
use DevpuraShalin\Security\Files\UploadInspector;
use DevpuraShalin\Security\Services\OperationalReporter;
use DevpuraShalin\Security\Tests\Fixtures\PdfDocument;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Route;
use Symfony\Component\Process\ExecutableFinder;
use Symfony\Component\Process\Process;

/** Linux CI requires real qpdf; unsupported hosts must fail closed, never skip. */
final class PdfPipelineTest extends TestCase
{
    private string $root;

    protected function setUp(): void
    {
        parent::setUp();
        $this->root = realpath(sys_get_temp_dir()).'/shield-owned-pdf-'.bin2hex(random_bytes(8));
        mkdir($this->root, 0700);
        $binary = config('security.uploads.pdf.binary');
        if (! is_string($binary) || ! is_file($binary)) {
            $binary = (new ExecutableFinder)->find('qpdf');
        }
        if (getenv('SHIELD_PDF_REQUIRED') === '1') {
            self::assertSame('Linux', PHP_OS_FAMILY);
            self::assertNotNull($binary, 'Required native PDF parser was not provisioned.');
        }
        config(['security.uploads.pdf.binary' => $binary ?? '/nonexistent-owned-qpdf-fixture']);
    }

    protected function tearDown(): void
    {
        try {
            if (isset($this->root) && is_dir($this->root)) {
                self::assertTrue(app('files')->deleteDirectory($this->root));
            }
        } finally {
            parent::tearDown();
        }
    }

    protected function defineRoutes($router): void
    {
        Route::post('/pdf-upload', fn () => 'host-handled');
    }

    private function qualified(): bool
    {
        return PHP_OS_FAMILY === 'Linux' && is_file(config('security.uploads.pdf.binary')) && is_string(config('security.uploads.pdf.binary_sha256')) && strlen(config('security.uploads.pdf.binary_sha256')) === 64;
    }

    private function transform(string $bytes, array $arguments): string
    {
        $input = $this->root.'/input.pdf';
        $output = $this->root.'/output.pdf';
        file_put_contents($input, $bytes);
        $process = new Process([config('security.uploads.pdf.binary'), ...$arguments, $input, $output]);
        $process->setTimeout(5);
        $process->mustRun();

        return file_get_contents($output);
    }

    public function test_actual_static_pdf_requires_successful_bounded_native_inspection(): void
    {
        $file = UploadedFile::fake()->createWithContent('controlled.pdf', PdfDocument::bytes());
        $result = app(UploadInspector::class)->inspect($file, hrtime(true) / 1e9 + 5);
        self::assertSame($this->qualified() ? 'approved' : 'manual_review', $result->status);
        self::assertSame($this->qualified() ? 'unscanned' : 'unavailable', $result->scanner->status);
        config(['security.mode' => 'protect']);
        $this->post('/pdf-upload', ['file' => $file])->assertStatus($this->qualified() ? 200 : 503);
    }

    public function test_existing_five_argument_sdk_construction_retains_required_document_inspection(): void
    {
        $inspector = new UploadInspector(app(FilenamePolicy::class),
            app(ImageInspector::class), app(ArchiveInspector::class),
            app(OperationalReporter::class), app(RateLimiter::class));
        $result = $inspector->inspect(UploadedFile::fake()->createWithContent('controlled.pdf', PdfDocument::bytes()), hrtime(true) / 1e9 + 5);
        self::assertSame($this->qualified() ? 'approved' : 'manual_review', $result->status);
    }

    public function test_allowed_filename_alias_cannot_bypass_native_pdf_inspection(): void
    {
        config(['security.uploads.allowed' => ['dat' => ['application/pdf']]]);
        $result = app(UploadInspector::class)->inspect(UploadedFile::fake()->createWithContent('controlled.dat', PdfDocument::bytes()), hrtime(true) / 1e9 + 5);
        self::assertSame($this->qualified() ? 'approved' : 'manual_review', $result->status);
        config(['security.uploads.pdf.binary_sha256' => null]);
        self::assertSame('manual_review', app(UploadInspector::class)->inspect(UploadedFile::fake()->createWithContent('controlled.dat', PdfDocument::bytes()), hrtime(true) / 1e9 + 5)->status);
    }

    public function test_compressed_object_stream_javascript_cannot_bypass_raw_byte_indicators(): void
    {
        if (! $this->qualified()) {
            self::assertSame('unavailable', app(PdfInspector::class)->inspect(__FILE__, 1));

            return;
        }
        $bytes = $this->transform(PdfDocument::bytes('/OpenAction 5 0 R', '', ['<< /S /Java#53cript /J#53 (controlled fixture) >>']), ['--object-streams=generate', '--stream-data=compress']);
        self::assertStringNotContainsString('/JavaScript', $bytes);
        $result = app(UploadInspector::class)->inspect(UploadedFile::fake()->createWithContent('controlled.pdf', $bytes), hrtime(true) / 1e9 + 5);
        self::assertSame('rejected', $result->status);
        self::assertContains('upload.document', array_column($result->findings, 'rule'));
    }

    public function test_native_parser_and_decoded_stream_budget_cannot_silently_approve_uninspectable_files(): void
    {
        if (! $this->qualified()) {
            self::assertSame('unavailable', app(PdfInspector::class)->inspect(__FILE__, 1));

            return;
        }
        $bytes = $this->transform(PdfDocument::bytes('', str_repeat('q Q ', 10000)), ['--stream-data=compress']);
        config(['security.uploads.pdf.max_decoded_bytes' => 100]);
        $result = app(UploadInspector::class)->inspect(UploadedFile::fake()->createWithContent('controlled.pdf', $bytes), hrtime(true) / 1e9 + 5);
        self::assertSame('rejected', $result->status);
        self::assertContains('upload.document', array_column($result->findings, 'rule'));
        config(['security.uploads.pdf.binary' => '/nonexistent-owned-qpdf-fixture']);
        self::assertSame('manual_review', app(UploadInspector::class)->inspect(UploadedFile::fake()->createWithContent('controlled.pdf', PdfDocument::bytes()), hrtime(true) / 1e9 + 5)->status);
    }

    public function test_invalid_document_configuration_never_approves_content(): void
    {
        foreach (['max_objects' => 0, 'max_pages' => PHP_INT_MAX, 'max_decoded_bytes' => 524289, 'binary' => 'qpdf'] as $key => $value) {
            $original = config('security.uploads.pdf');
            config(['security.uploads.pdf.'.$key => $value]);
            self::assertSame('unavailable', app(PdfInspector::class)->inspect(__FILE__, 1));
            config(['security.uploads.pdf' => $original]);
        }
    }
}
