<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Http;

use DevpuraShalin\Security\Contracts\IdempotencyStore;
use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Services\State;

final class WebhookVerifier
{
    public function __construct(private State $state) {}

    /** Protocol: hex HMAC-SHA256(timestamp + "." + raw body). Verify before consuming replay ID. */
    public function verify(string $provider, string $body, string $timestamp, string $signature, string $secret, int $tolerance = 300): bool
    {
        $maximum = config('security.limits.body_bytes');
        if (! is_int($maximum) || $maximum < 1 || $maximum > 16777216 || $secret === '' || strlen($secret) > 4096 || strlen($provider) > 64 || $provider === '' || $tolerance < 1 || $tolerance > 900 || strlen($timestamp) !== 10 || ! ctype_digit($timestamp) || abs(time() - (int) $timestamp) > $tolerance || strlen($body) > $maximum) {
            return false;
        }
        if (! hash_equals(hash_hmac('sha256', $timestamp.'.'.$body, $secret), $signature)) {
            return false;
        }

        $redactor = app(Redactor::class);
        $id = $redactor->fingerprint(json_encode(['legacy.webhook', config('security.application'), $provider, $this->state->key($signature)], JSON_THROW_ON_ERROR));
        $store = app(IdempotencyStore::class);
        $claim = $store->claim($id, $redactor->fingerprint($body), max(60, 2 * $tolerance + 1));
        if ($claim->state !== 'owned') {
            return false;
        }
        // Legacy bool API consumes a verification nonce, not a host-processing receipt.
        $store->finish($claim, 204);

        return true;
    }
}
