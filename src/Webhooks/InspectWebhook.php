<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Webhooks;

use Closure;
use DevpuraShalin\Security\Contracts\IdempotencyStore;
use DevpuraShalin\Security\Contracts\UncertainIdempotencyStore;
use DevpuraShalin\Security\Contracts\WebhookVerifier;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\IdempotencyClaim;
use DevpuraShalin\Security\Data\InspectionTrace;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Services\Redactor;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\Response;

final class InspectWebhook
{
    public function __construct(private WebhookVerifier $verifier, private IdempotencyStore $store, private Redactor $redactor) {}

    public function handle(InspectionTrace $trace, Closure $next): Response
    {
        try {
            $result = $this->prepare($trace);
        } catch (\Throwable $error) {
            Log::error('Security Shield webhook control unavailable', ['exception' => $error::class]);
            $result = in_array($trace->mode, ['protect', 'strict'], true)
                ? new Response('Security service unavailable.', 503, ['Retry-After' => '60']) : null;
        }
        if ($result instanceof Response) {
            return $result;
        }
        $response = $next($trace->context->request);
        if ($result instanceof IdempotencyClaim) {
            try {
                // Only successful host acceptance can be acknowledged on a retry.
                $status = $response->getStatusCode();
                if ($status >= 200 && $status < 300) {
                    $this->store->finish($result, $status);
                } elseif ($this->store instanceof UncertainIdempotencyStore) {
                    $this->store->finishUncertain($result, $status);
                }
                // A custom base store without this extension keeps non-2xx work
                // pending; never invent an HTTP status to force a state change.
            } catch (\Throwable $error) {
                Log::error('Security Shield webhook completion uncertain', ['exception' => $error::class]);
            }
        }

        return $response;
    }

    private function prepare(InspectionTrace $trace): IdempotencyClaim|Response|null
    {
        $name = $trace->settings['webhook'] ?? null;
        $providers = config('security.webhooks.providers', []);
        if (! is_string($name) || ! preg_match('/^[a-z0-9_-]{1,64}$/D', $name) || ! is_array($providers) || ! isset($providers[$name]) || ! is_array($providers[$name])) {
            throw new ControlUnavailable('webhook_policy');
        }
        $provider = $providers[$name];
        $seconds = $provider['retention'] ?? 604800;
        $tolerance = $provider['tolerance'] ?? 300;
        $maximum = config('security.limits.body_bytes');
        if (! is_int($seconds) || $seconds < 60 || $seconds > 604800 || ! is_int($tolerance) || $seconds < $tolerance * 2 + 60 || ! is_int($maximum) || $maximum < 1 || $maximum > 16777216 || ! $trace->context->request->isMethod('POST')) {
            throw new ControlUnavailable('webhook_policy');
        }
        if (isset($trace->settings['idempotency'])) {
            // Webhooks have their own authenticated receipt key. Do not nest two
            // independent claims whose completion ordering could acknowledge lost work.
            throw new ControlUnavailable('webhook_policy');
        }
        $stream = $trace->context->request->getContent(true);
        if (! is_resource($stream)) {
            throw new ControlUnavailable('request_body');
        }
        try {
            $body = stream_get_contents($stream, $maximum + 1);
            if ($body === false) {
                throw new ControlUnavailable('request_body');
            }
        } finally {
            if (! rewind($stream)) {
                throw new ControlUnavailable('request_body');
            }
        }
        if (strlen($body) > $maximum) {
            return $this->reject($trace, 'size', 413);
        }
        $verified = $this->verifier->verify($trace->context->request, $body, $provider);
        if ($verified === null) {
            return $this->reject($trace, 'signature', 401);
        }
        if (! preg_match('/^[a-f0-9]{64}$/D', $verified->eventFingerprint) || ! preg_match('/^[a-f0-9]{64}$/D', $verified->payloadFingerprint)) {
            throw new ControlUnavailable('webhook_verifier');
        }
        if (! in_array($trace->mode, ['protect', 'strict'], true)) {
            return null;
        }
        // Delivery IDs and caller IP/credentials are not authenticated by every
        // provider. Never let changing those values bypass an authenticated receipt.
        $id = $this->redactor->fingerprint(json_encode(['webhook', config('security.application'), $name, $verified->eventFingerprint], JSON_THROW_ON_ERROR));
        $claim = $this->store->claim($id, $verified->payloadFingerprint, $seconds);
        if ($claim->state === 'owned') {
            return $claim;
        }
        if ($claim->state === 'completed' && $claim->responseStatus >= 200 && $claim->responseStatus < 300) {
            return new Response('', 204);
        }

        return $this->reject($trace, 'replay', $claim->state === 'conflict' ? 422 : 409);
    }

    private function reject(InspectionTrace $trace, string $reason, int $status): ?Response
    {
        $trace->observations[] = new Finding('webhook.'.$reason, 'webhook_security', $reason === 'signature' ? 80 : 25, 1, 'headers');
        if (! in_array($trace->mode, ['protect', 'strict'], true)) {
            return null;
        }
        $trace->enforced = true;
        $trace->action = 'block';

        return new Response('Webhook rejected by security policy.', $status, ['Content-Type' => 'text/plain']);
    }
}
