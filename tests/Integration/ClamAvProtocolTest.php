<?php

namespace DevpuraShalin\Security\Tests\Integration;

use DevpuraShalin\Security\Files\ClamAvScanner;
use DevpuraShalin\Security\Tests\Fixtures\ControlledClamServer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\TestCase;

#[Group('integration')]
#[Group('scanner-transport')]
final class ClamAvProtocolTest extends TestCase
{
    public static function replies(): array
    {
        return [
            'clean' => ["stream: OK\0", 'clean', 'clamav.clean'],
            'infected' => ["stream: Win.Test.EICAR_HDB-1 FOUND\0", 'infected', 'clamav.infected'],
            'scan limit' => ["stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND\0", 'unavailable', 'scanner.incomplete_inspection'],
            'encrypted' => ["stream: Heuristics.Encrypted.Zip FOUND\0", 'unavailable', 'scanner.incomplete_inspection'],
            'daemon error' => ["INSTREAM size limit exceeded. ERROR\0", 'unavailable', 'scanner.invalid_reply'],
            'secret diagnostics' => ["stream: private-password=never-store ERROR\0", 'unavailable', 'scanner.invalid_reply'],
            'oversized reply' => [str_repeat('x', 513)."\0", 'unavailable', 'scanner.reply_limit'],
            'missing terminator' => ['stream: OK', 'unavailable', 'scanner.io_failure'],
        ];
    }

    #[DataProvider('replies')]
    public function test_real_framed_stream_and_bounded_verdicts(string $reply, string $status, string $reason): void
    {
        $fixture = new ControlledClamServer($reply);
        $stream = fopen('php://temp', 'w+b');
        $bytes = str_repeat('bounded-owned-fixture', 4000);
        fwrite($stream, $bytes);
        rewind($stream);
        try {
            $result = (new ClamAvScanner($fixture->endpoint))->scan($stream, 100000, 2);
            self::assertSame($status, $result->status);
            self::assertSame($reason, $result->reason);
            self::assertStringNotContainsString('never-store', json_encode($result));
        } finally {
            fclose($stream);
            $receipt = $fixture->finish();
        }
        self::assertSame(strlen($bytes), $receipt['bytes']);
        self::assertSame(hash('sha256', $bytes), $receipt['digest']);
        self::assertTrue($receipt['complete']);
    }

    public function test_split_reply_is_reassembled_and_host_error_handler_is_restored(): void
    {
        $fixture = new ControlledClamServer("stream: OK\0", true);
        $stream = fopen('php://temp', 'w+b');
        $handler = static fn () => false;
        set_error_handler($handler);
        try {
            self::assertSame('clean', (new ClamAvScanner($fixture->endpoint))->scan($stream, 100, 2)->status);
            $previous = set_error_handler(static fn () => false);
            self::assertSame($handler, $previous);
            restore_error_handler();
        } finally {
            restore_error_handler();
            fclose($stream);
            $fixture->finish();
        }
    }

    public function test_stalled_daemon_has_an_absolute_fractional_deadline(): void
    {
        $fixture = new ControlledClamServer('', false, true);
        $stream = fopen('php://temp', 'w+b');
        $started = hrtime(true);
        try {
            $result = (new ClamAvScanner($fixture->endpoint))->scan($stream, 100, .03);
            self::assertSame('unavailable', $result->status);
            self::assertSame('scanner.timeout', $result->reason);
            self::assertLessThan(.5, (hrtime(true) - $started) / 1e9);
        } finally {
            fclose($stream);
            $fixture->finish();
        }
    }

    public function test_actual_input_bytes_are_bounded_before_a_clean_verdict(): void
    {
        $fixture = new ControlledClamServer("stream: OK\0", false, false, true);
        $stream = fopen('php://temp', 'w+b');
        fwrite($stream, 'larger-than-budget');
        rewind($stream);
        try {
            $result = (new ClamAvScanner($fixture->endpoint))->scan($stream, 1, 2);
            self::assertSame('unavailable', $result->status);
            self::assertSame('scanner.input_limit', $result->reason);
        } finally {
            fclose($stream);
            $receipt = $fixture->finish();
        }
        self::assertFalse($receipt['complete']);
        self::assertSame(0, $receipt['bytes']);
    }

    public function test_missing_daemon_is_not_reported_as_clean(): void
    {
        $stream = fopen('php://temp', 'w+b');
        try {
            $result = (new ClamAvScanner('unix:///tmp/shield-no-clamd-'.bin2hex(random_bytes(8))))->scan($stream, 100, 1);
            self::assertSame('unavailable', $result->status);
            self::assertSame('scanner.io_failure', $result->reason);
        } finally {
            fclose($stream);
        }
    }

    public function test_external_endpoints_cannot_receive_file_bytes(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new ClamAvScanner('tcp://example.com:3310');
    }
}
