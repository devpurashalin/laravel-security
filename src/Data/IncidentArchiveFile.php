<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Data;

use DevpuraShalin\Security\Files\QuarantineFile;

/** Receipt and reader come from one authenticated record, preventing metadata/read TOCTOU. */
final class IncidentArchiveFile implements \JsonSerializable
{
    public function __construct(#[\SensitiveParameter] private QuarantineFile $file, private array $metadata) {}

    public function metadata(): array
    {
        return $this->metadata;
    }

    public function stream(): mixed
    {
        return $this->file->stream();
    }

    public function close(): void
    {
        $this->file->close();
    }

    public function jsonSerialize(): never
    {
        throw new \LogicException('Private archive readers cannot be serialized.');
    }

    public function __serialize(): array
    {
        throw new \LogicException('Private archive readers cannot be queued.');
    }

    public function __debugInfo(): array
    {
        return ['private_archive' => true];
    }
}
