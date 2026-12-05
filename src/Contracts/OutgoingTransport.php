<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

use DevpuraShalin\Security\Data\ResolvedDestination;
use Illuminate\Http\Client\Response;

interface OutgoingTransport
{
    /** One pinned hop only; redirects must return to destination policy. Never retain request state. */
    public function send(string $method, #[\SensitiveParameter] ResolvedDestination $destination, #[\SensitiveParameter] array $headers, #[\SensitiveParameter] ?string $body, array $limits): Response;
}
