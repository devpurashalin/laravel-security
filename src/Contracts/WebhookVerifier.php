<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

use DevpuraShalin\Security\Data\VerifiedWebhook;
use Illuminate\Http\Request;

interface WebhookVerifier
{
    /** Policy/secret material is trusted configuration; return only keyed fingerprints. */
    public function verify(Request $request, string $body, array $provider): ?VerifiedWebhook;
}
