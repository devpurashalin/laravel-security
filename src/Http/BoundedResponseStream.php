<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Http;

use DevpuraShalin\Security\Exceptions\ResponseTooLarge;
use GuzzleHttp\Psr7\StreamDecoratorTrait;
use GuzzleHttp\Psr7\Utils;
use Psr\Http\Message\StreamInterface;

/** Bounds actual writes, including responses without trustworthy Content-Length. */
final class BoundedResponseStream implements StreamInterface
{
    use StreamDecoratorTrait;

    private int $written = 0;

    public function __construct(private int $maximum)
    {
        if ($maximum < 1 || $maximum > 16777216) {
            throw new \InvalidArgumentException('Invalid response memory budget.');
        }
        $this->stream = Utils::streamFor(fopen('php://memory', 'w+'));
    }

    public function write(string $string): int
    {
        if (strlen($string) > $this->maximum - $this->written) {
            throw new ResponseTooLarge('External response exceeds its bounded byte budget.');
        }
        $written = $this->stream->write($string);
        $this->written += $written;

        return $written;
    }
}
