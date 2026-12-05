<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\WebhookClock;
use DevpuraShalin\Security\Contracts\WebhookVerifier;
use DevpuraShalin\Security\Http\WebhookVerifier as LegacyWebhookVerifier;
use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;

final class WebhookTest extends TestCase
{
    public function test_signature_freshness_and_replay(): void
    {
        $v = app(LegacyWebhookVerifier::class);
        $time = (string) time();
        $sig = hash_hmac('sha256', $time.'.{}', 'secret');
        self::assertFalse($v->verify('a', '{}', $time, 'bad', 'secret'));
        self::assertTrue($v->verify('a', '{}', $time, $sig, 'secret'));
        self::assertFalse($v->verify('a', '{}', $time, $sig, 'secret'));
        app('cache')->store('array')->flush();
        self::assertFalse($v->verify('a', '{}', $time, $sig, 'secret'));
        self::assertFalse($v->verify('a', '{}', '1', $sig, 'secret'));
    }

    private const SECRET = 'synthetic-webhook-secret-for-fixtures';

    private const TIME = 2000000000;

    private static int $executed = 0;

    private static int $status = 201;

    private static bool $throws = false;

    private static string $body = '';

    protected function defineRoutes($router): void
    {
        self::$executed = 0;
        self::$status = 201;
        self::$throws = false;
        self::$body = '';
        Route::post('/hooks/alias', function () {
            self::$executed++;

            return response('accepted', self::$status);
        });
        Route::post('/hooks/fixture', function (Request $request) {
            self::$executed++;
            self::$body = $request->getContent();
            if (self::$throws) {
                throw new \RuntimeException('host webhook failure');
            }

            return response('accepted', self::$status);
        });
    }

    private function provider(string $driver): void
    {
        config(['security.mode' => 'protect', 'security.policies' => ['/hooks/*' => ['webhook' => 'fixture']], 'security.webhooks.providers.fixture' => ['driver' => $driver, 'secrets' => [self::SECRET], 'tolerance' => 300, 'retention' => 86400]]);
        app()->instance(WebhookClock::class, new class(self::TIME) implements WebhookClock
        {
            public function __construct(private int $time) {}

            public function timestamp(): int
            {
                return $this->time;
            }
        });
    }

    private function deliver(string $driver, string $body, int $timestamp = self::TIME, array $extra = [])
    {
        $server = match ($driver) {
            'github' => ['HTTP_X_HUB_SIGNATURE_256' => 'sha256='.hash_hmac('sha256', $body, self::SECRET)],
            'slack' => ['HTTP_X_SLACK_REQUEST_TIMESTAMP' => (string) $timestamp, 'HTTP_X_SLACK_SIGNATURE' => 'v0='.hash_hmac('sha256', 'v0:'.$timestamp.':'.$body, self::SECRET)],
            'stripe' => ['HTTP_STRIPE_SIGNATURE' => 't='.$timestamp.',v1='.hash_hmac('sha256', $timestamp.'.'.$body, self::SECRET)],
        };

        return $this->call('POST', '/hooks/fixture', [], [], [], array_replace(['CONTENT_TYPE' => 'application/json'], $server, $extra), $body);
    }

    public function test_all_protocols_verify_original_bytes_and_acknowledge_completed_retries_without_execution(): void
    {
        foreach (['github', 'slack', 'stripe'] as $driver) {
            $this->provider($driver);
            $body = " \n".json_encode(['id' => 'evt_'.$driver, 'event_id' => 'event_'.$driver, 'message' => 'hello café'], JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE)."\n";
            $this->deliver($driver, $body)->assertCreated();
            self::assertSame($body, self::$body);
            $this->deliver($driver, $body)->assertNoContent();
        }
        self::assertSame(3, self::$executed);
        self::assertSame(3, DB::table('security_idempotency')->count());
    }

    public function test_body_tampering_or_missing_signature_never_creates_a_receipt(): void
    {
        $this->provider('github');
        $body = '{"id":"evt_test"}';
        $this->deliver('github', $body, extra: ['HTTP_X_HUB_SIGNATURE_256' => 'sha256='.hash_hmac('sha256', 'different bytes', self::SECRET)])->assertUnauthorized();
        $this->call('POST', '/hooks/fixture', [], [], [], ['CONTENT_TYPE' => 'application/json'], $body)->assertUnauthorized();
        self::assertSame(0, self::$executed);
        self::assertSame(0, DB::table('security_idempotency')->count());
    }

    public function test_slack_and_stripe_require_fresh_signed_timestamps_in_both_directions(): void
    {
        foreach (['slack', 'stripe'] as $driver) {
            $this->provider($driver);
            foreach ([self::TIME - 301, self::TIME + 301] as $timestamp) {
                $this->deliver($driver, '{"id":"evt_test"}', $timestamp)->assertUnauthorized();
            }
        }
        self::assertSame(0, self::$executed);
    }

    public function test_changing_unsigned_delivery_id_or_caller_identity_cannot_bypass_replay_protection(): void
    {
        $this->provider('github');
        $body = '{"message":"same signed payload"}';
        $this->deliver('github', $body, extra: ['HTTP_X_GITHUB_DELIVERY' => 'one', 'HTTP_AUTHORIZATION' => 'Bearer first', 'REMOTE_ADDR' => '192.0.2.1'])->assertCreated();
        $this->deliver('github', $body, extra: ['HTTP_X_GITHUB_DELIVERY' => 'two', 'HTTP_AUTHORIZATION' => 'Bearer changed', 'REMOTE_ADDR' => '192.0.2.2'])->assertNoContent();
        self::assertSame(1, self::$executed);
    }

    public function test_fresh_signature_for_an_existing_stripe_event_does_not_repeat_work(): void
    {
        $this->provider('stripe');
        $body = '{"id":"evt_same","amount":5}';
        $this->deliver('stripe', $body)->assertCreated();
        $this->deliver('stripe', $body, self::TIME + 1)->assertNoContent();
        $this->deliver('stripe', '{"id":"evt_same","amount":6}', self::TIME + 1)->assertStatus(422);
        self::assertSame(1, self::$executed);
    }

    public function test_rotation_checks_multiple_keys_and_v1_signatures(): void
    {
        $this->provider('stripe');
        config(['security.webhooks.providers.fixture.secrets' => ['old-synthetic-webhook-secret', self::SECRET]]);
        $body = '{"id":"evt_rotation"}';
        $signature = hash_hmac('sha256', self::TIME.'.'.$body, self::SECRET);
        $this->deliver('stripe', $body, extra: ['HTTP_STRIPE_SIGNATURE' => 't='.self::TIME.',v1='.str_repeat('0', 64).',v1='.$signature])->assertCreated();
        $this->deliver('stripe', '{"id":"evt_other"}', extra: ['HTTP_STRIPE_SIGNATURE' => 't='.self::TIME.',t='.self::TIME.',v1='.$signature])->assertUnauthorized();
    }

    public function test_host_failure_keeps_a_receipt_uncertain_instead_of_acknowledging_delivery(): void
    {
        $this->provider('github');
        self::$status = 500;
        $this->deliver('github', '{"message":"server error"}')->assertStatus(500);
        $this->deliver('github', '{"message":"server error"}')->assertStatus(409);
        self::assertSame(1, self::$executed);
        self::assertSame('uncertain', DB::table('security_idempotency')->value('state'));
    }

    public function test_host_exception_is_propagated_and_never_clears_the_pending_receipt(): void
    {
        $this->provider('github');
        self::$throws = true;
        $this->withoutExceptionHandling();
        try {
            $this->deliver('github', '{"message":"exception"}');
            self::fail('The host exception must propagate.');
        } catch (\RuntimeException $error) {
            self::assertSame('host webhook failure', $error->getMessage());
        }
        $this->deliver('github', '{"message":"exception"}')->assertStatus(409);
        self::assertSame(1, self::$executed);
    }

    public function test_monitor_observes_invalid_signatures_without_reserving_or_rejecting(): void
    {
        $this->provider('github');
        config(['security.mode' => 'monitor']);
        $this->deliver('github', '{"message":"monitor"}', extra: ['HTTP_X_HUB_SIGNATURE_256' => 'invalid'])->assertCreated();
        self::assertSame(1, self::$executed);
        self::assertSame(0, DB::table('security_idempotency')->count());
    }

    public function test_official_github_test_vector_and_duplicate_visible_headers(): void
    {
        $this->provider('github');
        $provider = ['driver' => 'github', 'secrets' => ["It's a Secret to Everybody"]];
        $request = Request::create('/hooks/fixture', 'POST');
        $request->headers->set('X-Hub-Signature-256', 'sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17');
        $verified = app(WebhookVerifier::class)->verify($request, 'Hello, World!', $provider);
        self::assertSame(app(Redactor::class)->fingerprint('Hello, World!'), $verified->eventFingerprint);
        $request->headers->set('X-Hub-Signature-256', [$request->header('X-Hub-Signature-256'), $request->header('X-Hub-Signature-256')]);
        self::assertNull(app(WebhookVerifier::class)->verify($request, 'Hello, World!', $provider));
    }

    public function test_missing_credentials_or_conflicting_receipt_policies_fail_closed(): void
    {
        $this->provider('github');
        config(['security.webhooks.providers.fixture.secrets' => []]);
        $this->deliver('github', '{"message":"configuration"}')->assertStatus(503);
        $this->provider('github');
        config(['security.policies./hooks/*.idempotency' => []]);
        $this->deliver('github', '{"message":"configuration"}')->assertStatus(503);
        self::assertSame(0, self::$executed);
    }

    public function test_default_unix_clock_validates_current_slack_signatures_without_receipt_side_effects(): void
    {
        $timestamp = time();
        $body = 'command=test&text=hello';
        $request = Request::create('/hooks/fixture', 'POST');
        $request->headers->set('X-Slack-Request-Timestamp', (string) $timestamp);
        $request->headers->set('X-Slack-Signature', 'v0='.hash_hmac('sha256', 'v0:'.$timestamp.':'.$body, self::SECRET));
        $verified = app(WebhookVerifier::class)->verify($request, $body, ['driver' => 'slack', 'secrets' => [self::SECRET]]);
        self::assertNotNull($verified);
        self::assertSame($timestamp, $verified->signedAt);
        self::assertSame(0, DB::table('security_idempotency')->count());
    }

    public function test_webhook_receipts_and_incidents_do_not_persist_secrets_or_payloads(): void
    {
        $this->provider('stripe');
        config(['security.incidents.driver' => 'database']);
        $body = '{"id":"evt_private","password":"private-password","note":"private-customer-value"}';
        $this->deliver('stripe', $body)->assertCreated();
        $this->deliver('stripe', $body, extra: ['HTTP_STRIPE_SIGNATURE' => 'private-signature'])->assertUnauthorized();
        $stored = DB::table('security_idempotency')->get()->toJson().DB::table('security_incidents')->get()->toJson();
        foreach ([self::SECRET, 'private-password', 'private-customer-value', 'private-signature', 'evt_private'] as $secret) {
            self::assertStringNotContainsString($secret, $stored);
        }
    }

    public function test_rejected_host_delivery_retains_its_actual_status_in_uncertain_state(): void
    {
        $this->provider('github');
        self::$status = 422;
        $this->deliver('github', '{"message":"business rejection"}')->assertStatus(422);
        $this->deliver('github', '{"message":"business rejection"}')->assertStatus(409);
        self::assertSame('uncertain', DB::table('security_idempotency')->value('state'));
        self::assertSame(422, DB::table('security_idempotency')->value('response_status'));
        self::assertSame(1, self::$executed);
    }

    public function test_shared_provider_receipt_cannot_be_bypassed_with_route_variants_or_aliases(): void
    {
        $this->provider('github');
        $body = '{"message":"same destination profile"}';
        $this->deliver('github', $body)->assertCreated();
        $server = ['CONTENT_TYPE' => 'application/json', 'HTTP_X_HUB_SIGNATURE_256' => 'sha256='.hash_hmac('sha256', $body, self::SECRET)];
        $this->call('POST', '/hooks/fixture/', [], [], [], $server, $body)->assertNoContent();
        $this->call('POST', '/hooks/alias', [], [], [], $server, $body)->assertNoContent();
        self::assertSame(1, self::$executed);
    }
}
