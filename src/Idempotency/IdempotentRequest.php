<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Idempotency;

use Closure;
use DevpuraShalin\Security\Contracts\IdempotencyStore;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\IdempotencyClaim;
use DevpuraShalin\Security\Data\InspectionTrace;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Services\Redactor;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\Response;

final class IdempotentRequest
{
    public function __construct(private IdempotencyStore $store, private Redactor $redactor) {}

    public function handle(InspectionTrace $trace, Closure $next): Response
    {
        try {
            $result = $this->prepare($trace);
        } catch (\Throwable $error) {
            Log::error('Security Shield idempotency claim failed', ['exception' => $error::class]);
            $result = in_array($trace->mode, ['protect', 'strict'], true)
                ? new Response('Security service unavailable.', 503, ['Retry-After' => '60']) : null;
        }
        if ($result instanceof Response) {
            return $result;
        }
        // Never invoke the application inside a package exception handler.
        $response = $next($trace->context->request);
        if ($result instanceof IdempotencyClaim) {
            try {
                $this->store->finish($result, $response->getStatusCode());
            } catch (\Throwable $error) {
                Log::error('Security Shield idempotency completion failed; claim remains uncertain', ['exception' => $error::class]);
            }
        }

        return $response;
    }

    private function prepare(InspectionTrace $trace): IdempotencyClaim|Response|null
    {
        $request = $trace->context->request;
        $policy = $trace->settings['idempotency'] ?? null;
        if ($policy === null) {
            return null;
        }
        if (! is_array($policy) || array_diff(array_keys($policy), ['required', 'seconds']) !== [] || ! is_bool($policy['required'] ?? true)) {
            throw new ControlUnavailable('idempotency_policy');
        }
        $seconds = $policy['seconds'] ?? config('security.api.idempotency.seconds');
        if (! is_int($seconds) || $seconds < 60 || $seconds > 604800 || in_array($request->method(), ['GET', 'HEAD', 'OPTIONS'], true)) {
            throw new ControlUnavailable('idempotency_policy');
        }
        $key = $request->header('Idempotency-Key');
        $valid = is_string($key) && preg_match('/^[\x21-\x7e]{8,128}$/D', $key);
        if (! $valid) {
            if ($key === null && ! ($policy['required'] ?? true)) {
                return null;
            }

            return $this->reject($trace, 'required', 400);
        }
        if (! in_array($trace->mode, ['protect', 'strict'], true)) {
            return null;
        }
        if (str_starts_with(strtolower((string) $request->header('Content-Type')), 'multipart/') || $request->files->count() > 0) {
            // PHP may consume multipart bytes before middleware; never fingerprint
            // an empty stream as though it represented the uploaded files.
            return $this->reject($trace, 'representation', 415);
        }
        $maximum = config('security.limits.body_bytes');
        if (! is_int($maximum) || $maximum < 1 || $maximum > 16777216) {
            throw new ControlUnavailable('idempotency_policy');
        }
        $stream = $request->getContent(true);
        if (! is_resource($stream)) {
            throw new ControlUnavailable('request_body');
        }
        try {
            $body = stream_get_contents($stream, $maximum + 1);
            if ($body === false || strlen($body) > $maximum || strlen((string) $request->server('QUERY_STRING', '')) > 16384) {
                return $this->reject($trace, 'size', 413);
            }
            $hash = $this->redactor->fingerprint(json_encode([$request->method(), $trace->context->path, $request->server('QUERY_STRING', ''), $request->header('Content-Type'), $this->redactor->fingerprint($body)], JSON_THROW_ON_ERROR));
        } finally {
            if (! rewind($stream)) {
                throw new ControlUnavailable('request_body');
            }
        }
        $id = $this->redactor->fingerprint(json_encode([config('security.application'), $trace->context->tenant, $trace->context->identity, $request->method(), $trace->context->path, $key], JSON_THROW_ON_ERROR));
        $claim = $this->store->claim($id, $hash, $seconds);
        if ($claim->state !== 'owned') {
            return $this->reject($trace, $claim->state, $claim->state === 'conflict' ? 422 : 409);
        }

        return $claim;
    }

    private function reject(InspectionTrace $trace, string $reason, int $status): ?Response
    {
        $trace->observations[] = new Finding('api.idempotency.'.$reason, 'duplicate_request', 25, 1, 'headers');
        if (! in_array($trace->mode, ['protect', 'strict'], true)) {
            return null;
        }
        $trace->enforced = true;
        $trace->action = 'block';

        $headers = ['Content-Type' => 'text/plain'];
        if (in_array($reason, ['pending', 'uncertain'], true)) {
            $headers['Retry-After'] = '60';
        }

        return new Response('Request cannot be repeated under the idempotency policy.', $status, $headers);
    }
}
