<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Data;

final readonly class VerifiedWebhook
{
    public function __construct(public string $eventFingerprint, public string $payloadFingerprint, public ?int $signedAt = null) {}
}
