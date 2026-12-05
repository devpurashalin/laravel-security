<?php

namespace DevpuraShalin\Security\Tests\Integration;

use DevpuraShalin\Security\Contracts\QuarantineStore;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Files\ClamAvScanner;
use DevpuraShalin\Security\Files\UploadInspector;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Component\Process\Process;

#[Group('integration')]
#[Group('clamav')]
final class ClamAvIntegrationTest extends TestCase
{
    private const EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';

    protected function defineRoutes($router): void
    {
        Route::post('/clam-upload', fn () => 'host-handled');
    }

    private function endpoint(): string
    {
        $endpoint = getenv('SHIELD_CLAMAV_ENDPOINT');
        if (! is_string($endpoint) || $endpoint === '') {
            self::markTestSkipped('Requires an explicitly configured owned ClamAV daemon.');
        }

        return $endpoint;
    }

    public function test_real_engine_accepts_clean_bytes_and_detects_the_standard_harmless_eicar_fixture(): void
    {
        config(['security.uploads.allowed' => ['txt' => ['text/plain']], 'security.uploads.clamav.enabled' => true, 'security.uploads.clamav.endpoint' => $this->endpoint(), 'security.uploads.scanner_required' => true]);
        $inspector = app(UploadInspector::class);
        $clean = $inspector->inspect(UploadedFile::fake()->createWithContent('private-customer-name.txt', 'Controlled clean scanner fixture.'), hrtime(true) / 1e9 + 5);
        self::assertSame('approved', $clean->status);
        self::assertSame('clean', $clean->scanner->status);
        $infected = $inspector->inspect(UploadedFile::fake()->createWithContent('controlled-eicar.txt', self::EICAR), hrtime(true) / 1e9 + 5);
        self::assertSame('rejected', $infected->status);
        self::assertSame('infected', $infected->scanner->status);
        self::assertSame(['upload.malware'], array_column($infected->findings, 'rule'));
        self::assertStringNotContainsString('private-customer-name', json_encode($clean));
        self::assertStringNotContainsString(self::EICAR, json_encode($infected));
    }

    public function test_actual_native_middleware_enforces_and_monitor_remains_report_only(): void
    {
        config(['security.mode' => 'protect', 'security.uploads.allowed' => ['txt' => ['text/plain']], 'security.uploads.clamav.enabled' => true, 'security.uploads.clamav.endpoint' => $this->endpoint()]);
        $this->post('/clam-upload', ['file' => UploadedFile::fake()->createWithContent('clean.txt', 'Controlled clean fixture.')])->assertOk();
        $this->post('/clam-upload', ['file' => UploadedFile::fake()->createWithContent('fixture.txt', self::EICAR)])->assertForbidden();
        config(['security.mode' => 'monitor']);
        $this->post('/clam-upload', ['file' => UploadedFile::fake()->createWithContent('fixture.txt', self::EICAR)])->assertOk();
    }

    public function test_real_antivirus_rejection_cannot_be_released_from_encrypted_quarantine(): void
    {
        $root = realpath(sys_get_temp_dir()).'/shield-clam-quarantine-'.bin2hex(random_bytes(8));
        config(['security.quarantine.enabled' => true, 'security.quarantine.path' => $root,
            'security.uploads.allowed' => ['txt' => ['text/plain']],
            'security.uploads.clamav.enabled' => true, 'security.uploads.clamav.endpoint' => $this->endpoint()]);
        try {
            $store = app(QuarantineStore::class);
            $record = $store->stage(UploadedFile::fake()->createWithContent('controlled-eicar.txt', self::EICAR), 'tenant', 'worker');
            self::assertSame('pending', $record['status']);
            $result = $store->inspect($record['id'], 'tenant', 'worker');
            self::assertSame('rejected', $result['status']);
            self::assertSame('infected', $result['scanner']);
            self::assertFalse($result['releasable']);
            foreach (glob($root.'/*/*.qsf') as $path) {
                self::assertStringNotContainsString(self::EICAR, file_get_contents($path));
            }
            try {
                $store->openApproved($record['id'], 'tenant', 'operator');
                self::fail('The real antivirus rejection was released.');
            } catch (ControlUnavailable) {
                self::assertSame(0, DB::table('security_audit_logs')->where('action', 'quarantine.released')->count());
            }
        } finally {
            if (is_dir($root)) {
                self::assertTrue(app('files')->deleteDirectory($root));
            }
        }
    }

    public function test_explicitly_owned_paused_daemon_times_out_and_recovers(): void
    {
        $endpoint = $this->endpoint();
        $container = getenv('SHIELD_CLAMAV_CONTAINER');
        if (! is_string($container) || ! preg_match('/^(?:shield-clamav-verification|[a-f0-9]{64})$/D', $container)) {
            self::markTestSkipped('Requires the explicitly owned disposable scanner container identity.');
        }
        $pause = new Process(['docker', 'pause', $container]);
        $pause->setTimeout(10);
        $pause->mustRun();
        $stream = fopen('php://temp', 'w+b');
        try {
            $started = hrtime(true);
            $result = (new ClamAvScanner($endpoint))->scan($stream, 100, .1);
            self::assertSame('unavailable', $result->status);
            self::assertSame('scanner.timeout', $result->reason);
            self::assertLessThan(1, (hrtime(true) - $started) / 1e9);
        } finally {
            $resume = new Process(['docker', 'unpause', $container]);
            $resume->setTimeout(10);
            $resume->mustRun();
            fclose($stream);
        }
        $stream = fopen('php://temp', 'w+b');
        try {
            self::assertSame('clean', (new ClamAvScanner($endpoint))->scan($stream, 100, 5)->status);
        } finally {
            fclose($stream);
        }
    }
}
