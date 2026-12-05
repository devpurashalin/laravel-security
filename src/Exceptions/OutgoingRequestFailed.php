<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Exceptions;

/** Never carries raw URL, credentials, body or an unsanitized previous exception. */
final class OutgoingRequestFailed extends \RuntimeException
{
    public function __construct(public readonly string $reason, public readonly ?int $responseStatus = null)
    {
        parent::__construct('Protected outgoing request failed: '.$reason);
    }
}
