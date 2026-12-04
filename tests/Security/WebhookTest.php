<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Http\WebhookVerifier;
use DevpuraShalin\Security\Tests\TestCase;

final class WebhookTest extends TestCase
{
    public function test_signature_freshness_and_replay(): void
    {
        $v = app(WebhookVerifier::class);
        $time = (string) time();
        $sig = hash_hmac('sha256', $time.'.{}', 'secret');
        self::assertFalse($v->verify('a', '{}', $time, 'bad', 'secret'));
        self::assertTrue($v->verify('a', '{}', $time, $sig, 'secret'));
        self::assertFalse($v->verify('a', '{}', $time, $sig, 'secret'));
        self::assertFalse($v->verify('a', '{}', '1', $sig, 'secret'));
    }
}
