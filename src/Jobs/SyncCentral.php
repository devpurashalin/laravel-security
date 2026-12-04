<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Jobs;

use DevpuraShalin\Security\Http\SafeHttpClient;
use DevpuraShalin\Security\Services\SignedPolicyVerifier;
use DevpuraShalin\Security\Services\State;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;

final class SyncCentral implements ShouldQueue
{
    use Queueable;

    public int $tries = 3;

    public function backoff(): array
    {
        return [30, 120, 600];
    }

    public function handle(SafeHttpClient $http, SignedPolicyVerifier $policies, State $state): void
    {
        if (! config('security.central.enabled')) {
            return;
        }
        $url = config('security.central.url');
        $token = config('security.central.token');
        if (! is_string($url) || ! is_string($token) || $token === '') {
            throw new \RuntimeException('Central URL and token required.');
        }
        // Health only; no tenant, user, incident payload or request content is transmitted.
        $response = $http->send('POST', rtrim($url, '/').'/v1/health', ['application' => config('security.application'), 'protocol' => 1, 'mode' => $state->mode()], ['Authorization' => 'Bearer '.$token]);
        $envelope = $response->json();
        if (is_array($envelope) && isset($envelope['payload'],$envelope['signature'])) {
            $policy = $policies->accept($envelope['payload'], $envelope['signature'], (string) config('security.central.public_key'));
            $state->cache()->put($state->key('central:pending'), $policy, max(1, $policy['expires'] - time()));
        }
    }
}
