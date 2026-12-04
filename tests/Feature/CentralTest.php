<?php

namespace DevpuraShalin\Security\Tests\Feature;

use DevpuraShalin\Security\Contracts\DnsResolver;
use DevpuraShalin\Security\Http\SafeHttpClient;
use DevpuraShalin\Security\Jobs\SyncCentral;
use DevpuraShalin\Security\Services\SignedPolicyVerifier;
use DevpuraShalin\Security\Services\State;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Support\Facades\Http;

final class CentralTest extends TestCase
{
    public function test_local_simulated_service_signed_policy_staged_without_execution(): void
    {
        $keys = sodium_crypto_sign_keypair();
        $payload = json_encode(['application' => config('security.application'), 'version' => 1, 'expires' => time() + 60, 'disabled_rules' => ['input.sql']]);
        $signature = base64_encode(sodium_crypto_sign_detached($payload, sodium_crypto_sign_secretkey($keys)));
        config(['security.central.enabled' => true, 'security.central.url' => 'https://central.example', 'security.central.token' => 'private-secret', 'security.central.public_key' => base64_encode(sodium_crypto_sign_publickey($keys)), 'security.outgoing.enabled' => true, 'security.outgoing.allow' => ['central.example']]);
        Http::fake(['central.example/*' => Http::response(['payload' => $payload, 'signature' => $signature])]);
        $client = new SafeHttpClient(new class implements DnsResolver
        {
            public function resolve(string $host): array
            {
                return ['93.184.216.34'];
            }
        });
        $job = new SyncCentral;
        $job->handle($client, app(SignedPolicyVerifier::class), app(State::class));
        Http::assertSent(fn ($r) => $r->hasHeader('Authorization', 'Bearer private-secret') && $r['protocol'] === 1 && ! isset($r['tenant']) && ! isset($r['body']));
        self::assertSame(1, app(State::class)->cache()->get(app(State::class)->key('central:pending'))['version']);
        self::assertSame([], config('security.disabled_rules'));
        self::assertSame([30, 120, 600], $job->backoff());
    }

    public function test_disabled_central_does_not_transmit(): void
    {
        Http::fake();
        (new SyncCentral)->handle(app(SafeHttpClient::class), app(SignedPolicyVerifier::class), app(State::class));
        Http::assertNothingSent();
    }
}
