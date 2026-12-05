<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Files\UploadInspector;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Http\UploadedFile;
use PHPUnit\Framework\Attributes\DataProvider;

final class ArchivePipelineTest extends TestCase
{
    private function archive(array $entries, bool $encrypted = false, bool $badCrc = false): UploadedFile
    {
        $path = tempnam(sys_get_temp_dir(), 'shield-owned-zip');
        try {
            $zip = new \ZipArchive;
            self::assertTrue($zip->open($path, \ZipArchive::OVERWRITE));
            foreach ($entries as $name => $bytes) {
                self::assertTrue($zip->addFromString($name, $bytes));
                self::assertTrue($zip->setCompressionName($name, \ZipArchive::CM_DEFLATE));
                if ($encrypted) {
                    self::assertTrue($zip->setEncryptionName($name, \ZipArchive::EM_AES_256, 'controlled-fixture'));
                }
            }
            self::assertTrue($zip->close());
            $bytes = file_get_contents($path);
            if ($badCrc) {
                $central = strpos($bytes, "PK\x01\x02");
                self::assertIsInt($central);
                $bytes = substr_replace($bytes, pack('V', 0), $central + 16, 4);
                $bytes = substr_replace($bytes, pack('V', 0), 14, 4);
            }

            return UploadedFile::fake()->createWithContent('archive.zip', $bytes);
        } finally {
            unlink($path);
        }
    }

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('security.uploads.allowed', ['zip' => ['application/zip']]);
    }

    public function test_valid_archive_reads_entries_without_extracting_them(): void
    {
        $result = app(UploadInspector::class)->inspect($this->archive(['reports/summary.txt' => 'controlled safe report', 'readme.txt' => 'controlled instructions']), hrtime(true) / 1e9 + 5);
        self::assertSame('approved', $result->status);
        self::assertSame([], $result->findings);
        self::assertSame('unscanned', $result->scanner->status);
    }

    public static function unsafeEntries(): array
    {
        return [
            'traversal' => [['../outside.txt' => 'safe content']],
            'absolute' => [['/outside.txt' => 'safe content']],
            'windows separator' => [['folder\\outside.txt' => 'safe content']],
            'device' => [['reports/CON.txt' => 'safe content']],
            'case collision' => [['Report.txt' => 'first content', 'report.txt' => 'second content']],
            'nested extension' => [['nested.zip' => 'nested content']],
            'disguised nested archive' => [['document.txt' => "PK\x03\x04controlled fixture"]],
            'embedded executable' => [['document.txt' => "\x7fELFcontrolled fixture"]],
            'late PHP' => [['document.txt' => str_repeat('A', 65533).'<?php echo 1;']],
            'active document' => [['report.pdf' => "%PDF-1.4\n/Java#53cript (controlled indicator)"]],
            'office macro' => [['word/vbaProject.bin' => 'controlled macro indicator']],
            'office embedded object' => [['word/embeddings/document.bin' => 'controlled object']],
        ];
    }

    #[DataProvider('unsafeEntries')]
    public function test_unsafe_containers_do_not_receive_approval(array $entries): void
    {
        // Keep the late-content fixture below the compression policy so it also
        // exercises bounded decompression/content inspection rather than ratio admission.
        config(['security.uploads.archive_ratio' => 1000]);
        $result = app(UploadInspector::class)->inspect($this->archive($entries), hrtime(true) / 1e9 + 5);
        self::assertSame('rejected', $result->status);
        self::assertContains('upload.archive', array_column($result->findings, 'rule'));
    }

    public function test_expansion_ratio_and_declared_entry_and_total_byte_limits_are_enforced(): void
    {
        $bomb = $this->archive(['data.txt' => str_repeat('A', 100000)]);
        $started = hrtime(true);
        self::assertSame('rejected', app(UploadInspector::class)->inspect($bomb, hrtime(true) / 1e9 + 5)->status);
        self::assertLessThan(1, (hrtime(true) - $started) / 1e9);
        config(['security.uploads.archive_ratio' => 1000, 'security.uploads.archive_entry_bytes' => 10]);
        self::assertSame('rejected', app(UploadInspector::class)->inspect($this->archive(['data.txt' => 'longer than ten bytes']), hrtime(true) / 1e9 + 5)->status);
        config(['security.uploads.archive_entry_bytes' => 100, 'security.uploads.archive_bytes' => 20]);
        self::assertSame('rejected', app(UploadInspector::class)->inspect($this->archive(['one.txt' => 'twelve bytes', 'two.txt' => 'twelve bytes']), hrtime(true) / 1e9 + 5)->status);
    }

    public function test_encrypted_entries_and_crc_mismatches_are_not_treated_as_inspected(): void
    {
        $encrypted = app(UploadInspector::class)->inspect($this->archive(['data.txt' => 'controlled data'], true), hrtime(true) / 1e9 + 5);
        self::assertSame('rejected', $encrypted->status);
        self::assertContains('upload.archive', array_column($encrypted->findings, 'rule'));
        $corrupt = app(UploadInspector::class)->inspect($this->archive(['data.txt' => 'controlled data'], false, true), hrtime(true) / 1e9 + 5);
        self::assertSame('rejected', $corrupt->status);
        self::assertContains('upload.archive', array_column($corrupt->findings, 'rule'));
    }
}
