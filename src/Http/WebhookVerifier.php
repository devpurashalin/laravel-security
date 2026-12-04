<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Http;

use DevpuraShalin\Security\Services\State;

final class WebhookVerifier
{
    public function __construct(private State $state) {}

    /** Protocol: hex HMAC-SHA256(timestamp + "." + raw body). Verify before consuming replay ID. */
    public function verify(string $provider, string $body, string $timestamp, string $signature, string $secret, int $tolerance = 300): bool
    {
        if ($secret === '' || ! ctype_digit($timestamp) || abs(time() - (int) $timestamp) > $tolerance || strlen($body) > config('security.limits.body_bytes')) {
            return false;
        }
        if (! hash_equals(hash_hmac('sha256', $timestamp.'.'.$body, $secret), $signature)) {
            return false;
        }

        return $this->state->cache()->add($this->state->key('replay:'.$provider.':'.$signature), true, 2 * $tolerance + 1);
    }
}
