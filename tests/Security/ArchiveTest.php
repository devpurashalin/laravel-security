<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\UploadScanner;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Route;
use Symfony\Component\HttpFoundation\File\UploadedFile as SymfonyFile;

final class ArchiveTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        Route::post('/upload', fn () => 'ok');
    }

    private function archive(string $name, bool $symlink = false): UploadedFile
    {
        $path = tempnam(sys_get_temp_dir(), 'shield-zip');
        $zip = new \ZipArchive;
        $zip->open($path, \ZipArchive::OVERWRITE);
        $zip->addFromString($name, 'safe content');
        if ($symlink) {
            $zip->setExternalAttributesName($name, \ZipArchive::OPSYS_UNIX, 0120777 << 16);
        }
        $zip->close();
        $data = file_get_contents($path);
        unlink($path);

        return UploadedFile::fake()->createWithContent('archive.zip', $data);
    }

    public function test_archive_metadata_limits_and_traversal(): void
    {
        config(['security.mode' => 'protect', 'security.uploads.allowed' => ['zip' => ['application/zip']]]);
        $this->post('/upload', ['file' => $this->archive('document.txt')])->assertOk();
        $this->post('/upload', ['file' => $this->archive('../config.php')])->assertForbidden();
        config(['security.uploads.archive_entries' => 0]);
        $this->post('/upload', ['file' => $this->archive('document.txt')])->assertForbidden();
    }

    public function test_upload_count_disable_and_malware_provider(): void
    {
        config(['security.mode' => 'protect', 'security.uploads.max_files' => 1]);
        $this->post('/upload', ['files' => [UploadedFile::fake()->image('a.png'), UploadedFile::fake()->image('b.png')]])->assertForbidden();
        $this->app->bind(UploadScanner::class, fn () => new class implements UploadScanner
        {
            public function scan(SymfonyFile $file): ?string
            {
                return 'test verdict';
            }
        });
        $this->post('/upload', ['file' => UploadedFile::fake()->image('a.png')])->assertForbidden();
        config(['security.uploads.enabled' => false]);
        $this->post('/upload', ['file' => UploadedFile::fake()->createWithContent('a.php', 'script')])->assertOk();
    }

    public function test_archive_symlink_entry_rejected(): void
    {
        config(['security.mode' => 'protect', 'security.uploads.allowed' => ['zip' => ['application/zip']]]);
        $this->post('/upload', ['file' => $this->archive('link', true)])->assertForbidden();
    }
}
