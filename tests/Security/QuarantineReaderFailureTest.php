<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Files\QuarantineFile;
use DevpuraShalin\Security\Services\OperationalReporter;
use DevpuraShalin\Security\Tests\TestCase;

final class QuarantineReaderFailureTest extends TestCase
{
    public function test_explicit_cleanup_failure_is_visible_and_retry_can_finish_without_exposing_debug_data(): void
    {
        $stream = fopen('php://temp', 'w+b');
        $calls = 0;
        $reader = new QuarantineFile($stream, '/private/opaque-path', function () use ($stream, &$calls): void {
            if (++$calls === 1) {
                throw new \RuntimeException('controlled cleanup failure');
            }
            fclose($stream);
        }, app(OperationalReporter::class));
        try {
            $reader->close();
            self::fail('Explicit cleanup failure was hidden.');
        } catch (ControlUnavailable) {
            self::assertSame(['open' => true], $reader->__debugInfo());
            self::assertSame($stream, $reader->stream());
        }
        $reader->close();
        self::assertSame(2, $calls);
        self::assertSame(['open' => false], $reader->__debugInfo());
        $this->expectException(\LogicException::class);
        $reader->inspectionPath();
    }

    public function test_destructor_cleanup_failure_preserves_the_host_exception(): void
    {
        $stream = fopen('php://temp', 'w+b');
        $calls = 0;
        try {
            $reader = new QuarantineFile($stream, '/private/opaque-path', function () use (&$calls): never {
                $calls++;
                throw new \RuntimeException('controlled cleanup failure');
            }, app(OperationalReporter::class));
            unset($reader);
            self::assertSame(1, $calls);
            self::assertTrue(is_resource($stream));
        } finally {
            fclose($stream);
        }
    }
}
