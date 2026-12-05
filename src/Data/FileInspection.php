<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Data;

final readonly class FileInspection
{
    /** @param list<Finding> $findings */
    public function __construct(public string $status, public int $bytes, public string $mime, public ?string $digest, public FileScanResult $scanner, public array $findings)
    {
        if (! in_array($status, ['approved', 'rejected', 'manual_review'], true) || $bytes < 0 || $bytes > 104857601 || strlen($mime) > 128 || ($digest !== null && ! preg_match('/^[a-f0-9]{64}$/D', $digest)) || count($findings) > 16 || ($status === 'approved' && ($findings !== [] || in_array($scanner->status, ['infected', 'unavailable'], true)))) {
            throw new \InvalidArgumentException('Invalid bounded file inspection receipt.');
        }
    }
}
