<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Webhooks;

use DevpuraShalin\Security\Contracts\WebhookClock;
use DevpuraShalin\Security\Contracts\WebhookVerifier;
use DevpuraShalin\Security\Data\VerifiedWebhook;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Services\Redactor;
use Illuminate\Http\Request;

final class HmacWebhookVerifier implements WebhookVerifier
{
    public function __construct(private WebhookClock $clock, private Redactor $redactor) {}

    public function verify(Request $request, string $body, array $provider): ?VerifiedWebhook
    {
        $maximum = config('security.limits.body_bytes');
        if (! is_int($maximum) || $maximum < 1 || $maximum > 16777216) {
            throw new ControlUnavailable('webhook_policy');
        }
        if (strlen($body) > $maximum) {
            return null;
        }
        foreach (['X-Hub-Signature-256', 'X-Slack-Signature', 'X-Slack-Request-Timestamp', 'Stripe-Signature'] as $header) {
            if (count($request->headers->all($header)) > 1) {
                return null;
            }
        }
        $driver = $provider['driver'] ?? null;
        $secrets = $provider['secrets'] ?? [];
        $tolerance = $provider['tolerance'] ?? 300;
        if (! in_array($driver, ['github', 'slack', 'stripe'], true) || ! is_array($secrets) || count($secrets) < 1 || count($secrets) > 4 || ! is_int($tolerance) || $tolerance < 1 || $tolerance > 900) {
            throw new ControlUnavailable('webhook_policy');
        }
        foreach ($secrets as $secret) {
            if (! is_string($secret) || strlen($secret) < 16 || strlen($secret) > 4096 || trim($secret) === '') {
                throw new ControlUnavailable('webhook_credentials');
            }
        }
        $signedAt = null;
        $signatures = [];
        $message = $body;
        if ($driver === 'github') {
            $header = $request->header('X-Hub-Signature-256');
            if (! is_string($header) || ! preg_match('/^sha256=([a-f0-9]{64})$/D', $header, $matches)) {
                return null;
            }
            $signatures[] = $matches[1];
        } elseif ($driver === 'slack') {
            $header = $request->header('X-Slack-Signature');
            $timestamp = $request->header('X-Slack-Request-Timestamp');
            if (! is_string($header) || ! is_string($timestamp) || ! preg_match('/^v0=([a-f0-9]{64})$/D', $header, $matches) || ! preg_match('/^[0-9]{10}$/D', $timestamp)) {
                return null;
            }
            $signedAt = (int) $timestamp;
            $signatures[] = $matches[1];
            $message = 'v0:'.$timestamp.':'.$body;
        } else {
            $header = $request->header('Stripe-Signature');
            if (! is_string($header) || strlen($header) > 2048) {
                return null;
            }
            $parts = explode(',', $header);
            if (count($parts) > 16) {
                return null;
            }
            foreach ($parts as $part) {
                [$key, $value] = array_pad(explode('=', trim($part), 2), 2, '');
                if ($key === 't') {
                    if ($signedAt !== null || ! preg_match('/^[0-9]{10}$/D', $value)) {
                        return null;
                    }
                    $signedAt = (int) $value;
                } elseif ($key === 'v1') {
                    if (! preg_match('/^[a-f0-9]{64}$/D', $value)) {
                        return null;
                    }
                    $signatures[] = $value;
                }
            }
            if ($signedAt === null || $signatures === [] || count($signatures) > 4) {
                return null;
            }
            $message = $signedAt.'.'.$body;
        }
        if ($signedAt !== null && abs($this->clock->timestamp() - $signedAt) > $tolerance) {
            return null;
        }
        $valid = false;
        foreach ($secrets as $secret) {
            $expected = hash_hmac('sha256', $message, $secret);
            foreach ($signatures as $signature) {
                $valid = hash_equals($expected, $signature) || $valid;
            }
        }
        if (! $valid) {
            return null;
        }
        $payload = $this->redactor->fingerprint($body);
        $event = $payload;
        if ($driver !== 'github') {
            try {
                $data = json_decode($body, true, 32, JSON_THROW_ON_ERROR);
            } catch (\JsonException) {
                $data = null;
            }
            $id = is_array($data) ? ($data[$driver === 'stripe' ? 'id' : 'event_id'] ?? null) : null;
            if ($driver === 'stripe' && (! is_string($id) || ! str_starts_with($id, 'evt_'))) {
                return null;
            }
            if ($id !== null) {
                if (! is_string($id) || $id === '' || strlen($id) > 255 || preg_match('/[\x00-\x1f\x7f]/', $id)) {
                    return null;
                }
                $event = $this->redactor->fingerprint($driver.':'.$id);
            }
        }

        return new VerifiedWebhook($event, $payload, $signedAt);
    }
}
