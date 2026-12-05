<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Files;

use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Services\OperationalReporter;

/** Ephemeral private reader. Never serialize, queue, or expose its path as a URL. */
final class QuarantineFile implements \JsonSerializable
{
    private bool $closed = false;

    public function __construct(#[\SensitiveParameter] private mixed $stream, #[\SensitiveParameter] private string $path, #[\SensitiveParameter] private \Closure $cleanup, private OperationalReporter $reporter) {}

    public function stream(): mixed
    {
        if (! is_resource($this->stream)) {
            throw new \LogicException('The private quarantine reader is closed.');
        }

        return $this->stream;
    }

    /** @internal Only for bounded native inspection of this already-owned copy. */
    public function inspectionPath(): string
    {
        $this->stream();

        return $this->path;
    }

    public function close(): void
    {
        if ($this->closed) {
            return;
        }
        try {
            ($this->cleanup)();
            $this->closed = true;
        } catch (\Throwable $error) {
            $this->reporter->error('quarantine.reader_cleanup_failed', $error);
            throw new ControlUnavailable('quarantine_cleanup');
        }
    }

    public function __destruct()
    {
        try {
            $this->close();
        } catch (\Throwable $error) {
            // Destruction must not replace the host's exception/response. Explicit
            // close reports failure; ownership/quota remain until safe recovery.
            $this->reporter->error('quarantine.reader_cleanup_failed', $error);
        }
    }

    public function jsonSerialize(): never
    {
        throw new \LogicException('Private quarantine readers cannot be serialized.');
    }

    public function __serialize(): array
    {
        throw new \LogicException('Private quarantine readers cannot be queued or serialized.');
    }

    public function __debugInfo(): array
    {
        return ['open' => is_resource($this->stream)];
    }
}
