<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Services\SignedPolicyVerifier;
use DevpuraShalin\Security\Tests\TestCase;

final class PolicyTest extends TestCase
{
    public function test_signed_policy_acceptance_replay_and_forgery(): void
    {
        $keys = sodium_crypto_sign_keypair();
        $pub = base64_encode(sodium_crypto_sign_publickey($keys));
        $data = json_encode(['application' => config('security.application'), 'version' => 1, 'expires' => time() + 60, 'disabled_rules' => []]);
        $sig = base64_encode(sodium_crypto_sign_detached($data, sodium_crypto_sign_secretkey($keys)));
        $v = app(SignedPolicyVerifier::class);
        self::assertSame(1, $v->accept($data, $sig, $pub)['version']);
        $this->expectException(\RuntimeException::class);
        $v->accept($data, $sig, $pub);
    }

    public function test_policy_forgery_rejected(): void
    {
        $keys = sodium_crypto_sign_keypair();
        $this->expectException(\RuntimeException::class);
        app(SignedPolicyVerifier::class)->accept('{}', base64_encode(str_repeat('a', 64)), base64_encode(sodium_crypto_sign_publickey($keys)));
    }
}
