<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Middleware;

use Closure;
use DevpuraShalin\Security\Api\ApiRequestInspector;
use DevpuraShalin\Security\Contracts\ContextualDecisionPolicy;
use DevpuraShalin\Security\Contracts\DecisionPolicy;
use DevpuraShalin\Security\Contracts\RequestPolicyResolver;
use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Contracts\UserIdentityResolver;
use DevpuraShalin\Security\Data\Decision;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\InspectionTrace;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Detectors\SensitiveResourceDetector;
use DevpuraShalin\Security\Engine\Registry;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Firewall\Firewall;
use DevpuraShalin\Security\Idempotency\IdempotentRequest;
use DevpuraShalin\Security\RateLimiting\RequestRateLimiter;
use DevpuraShalin\Security\Services\CredentialFingerprints;
use DevpuraShalin\Security\Services\DefaultRequestPolicyResolver;
use DevpuraShalin\Security\Services\IncidentRecorder;
use DevpuraShalin\Security\Services\PolicyBoundary;
use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Services\State;
use DevpuraShalin\Security\Support\PathMatcher;
use DevpuraShalin\Security\Webhooks\InspectWebhook;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\BinaryFileResponse;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\StreamedResponse;

final class InspectRequest
{
    public function __construct(private Registry $registry, private DecisionPolicy $policy, private State $state, private Firewall $firewall, private Redactor $redactor, private TenantResolver $tenants, private IncidentRecorder $recorder) {}

    public function handle(Request $request, Closure $next): Response
    {
        if (! config('security.enabled') || $request->attributes->get('_shield_inspected')) {
            return $next($request);
        }
        $request->attributes->set('_shield_inspected', true);
        $request->attributes->set('_shield_active', true);
        try {
            return $this->run($request, $next);
        } finally {
            $request->attributes->remove('_shield_active');
            $trace = $request->attributes->get('_shield_trace');
            $request->attributes->remove('_shield_trace');
            if ($trace instanceof InspectionTrace) {
                $trace->dispose();
            }
            $leases = $request->attributes->get('_shield_rate_leases', []);
            $request->attributes->remove('_shield_rate_leases');
            if ($leases !== []) {
                try {
                    app(RequestRateLimiter::class)->release($leases);
                } catch (\Throwable $error) {
                    Log::error('Security Shield concurrency release failed; permits expire by lease deadline', ['exception' => $error::class]);
                }
            }
        }
    }

    public function identity(Request $request, Closure $next): Response
    {
        if (! config('security.enabled') || $request->attributes->get('_shield_identity_inspected') || $request->attributes->get('_shield_exempt') || $request->attributes->get('_shield_effective_mode') === 'disabled') {
            return $next($request);
        }
        if (! $request->attributes->get('_shield_inspected')) {
            return $this->handle($request, fn ($current) => $this->identity($current, $next));
        }
        $request->attributes->set('_shield_identity_inspected', true);
        try {
            $mode = config('security.emergency_disable') ? 'monitor' : ($request->attributes->get('_shield_effective_mode') ?? $this->state->mode());
            $userId = app(UserIdentityResolver::class)->resolve($request);
            $context = RequestContext::resolved($request, $this->tenants, $this->redactor, $userId);
            $settings = app(PolicyBoundary::class)->constrain($context, app(RequestPolicyResolver::class)->resolve($context), $mode);
            $mode = config('security.emergency_disable') ? 'monitor' : ($settings['mode'] ?? $mode);
            $request->attributes->set('_shield_effective_mode', $mode);
            if ($request->attributes->get('_shield_initial_failed') && in_array($mode, ['protect', 'strict'], true)) {
                throw new ControlUnavailable('request_phase');
            }
            $trace = $request->attributes->get('_shield_trace');
            if (! $trace instanceof InspectionTrace) {
                $trace = new InspectionTrace($context, [], $mode, $settings);
                $request->attributes->set('_shield_trace', $trace);
            }
            $trace->context = $context;
            $trace->mode = $mode;
            $previousRetry = $trace->settings['_rate_retry_after'] ?? 0;
            $trace->settings = $settings;
            if ($previousRetry > 0) {
                $trace->settings['_rate_retry_after'] = $previousRetry;
            }
            $trace->findings = array_merge($trace->findings, $this->identityFindings($context), $this->policyFindings($context, $settings));
            if (config('security.rate.enabled')) {
                $rate = app(RequestRateLimiter::class)->inspect($context, $settings, 'authenticated', $request->attributes->get('_shield_initial_identity'));
                $request->attributes->set('_shield_rate_leases', array_merge($request->attributes->get('_shield_rate_leases', []), $rate['leases']));
                $trace->findings = array_merge($trace->findings, $rate['findings']);
                if ($rate['retry_after'] > 0) {
                    $trace->settings['_rate_retry_after'] = max($trace->settings['_rate_retry_after'] ?? 0, $rate['retry_after']);
                }
            }
            if ($trace->findings !== [] && ! $trace->threatCounted) {
                $this->state->hit('metric:threats', 86400);
                $trace->threatCounted = true;
            }
            $decision = $this->decide($context, $trace->findings, $mode, $trace->settings);
            if (in_array($decision->action, ['block', 'limit'], true)) {
                $trace->enforced = true;
                $trace->action = $decision->action;
                $this->state->hit('metric:'.$decision->action, 86400);

                return $this->headers(new Response('Request rejected by security policy.', $decision->action === 'limit' ? 429 : 403, ['Content-Type' => 'text/plain', 'Retry-After' => (string) $decision->retryAfter]));
            }
        } catch (\Throwable $error) {
            Log::error('Security Shield authenticated inspection failed', ['exception' => $error::class]);
            $fallback = $this->fallback($request, new ControlUnavailable('identity', $error));
            if ($fallback !== null) {
                return $fallback;
            }
        }

        $trace = $request->attributes->get('_shield_trace');

        if ($trace instanceof InspectionTrace && array_key_exists('webhook', $trace->settings)) {
            return app(InspectWebhook::class)->handle($trace, $next);
        }

        return $trace instanceof InspectionTrace && array_key_exists('idempotency', $trace->settings)
            ? app(IdempotentRequest::class)->handle($trace, $next)
            : $next($request);
    }

    private function run(Request $request, Closure $next): Response
    {
        $inspection = null;
        try {
            $inspection = $this->inspect($request);
        } catch (\Throwable $e) {
            $request->attributes->set('_shield_initial_failed', true);
            Log::error('Security Shield inspection failed', ['exception' => $e::class]);
            $fallback = $this->fallback($request, $e);
            if ($fallback !== null) {
                return $fallback;
            }
            if ((config('security.failure') === 'closed' || ($e instanceof ControlUnavailable && $e->control === 'mode')) && ! config('security.emergency_disable') && ! $request->attributes->get('_shield_exempt')) {
                return new Response('Security service unavailable.', 503, ['Retry-After' => '60']);
            }
        }
        if ($inspection instanceof Response) {
            return $inspection;
        }
        // Never call the host application inside a package exception handler.
        $response = $next($request);
        $trace = $request->attributes->get('_shield_trace');
        if (! $trace instanceof InspectionTrace) {
            return $response;
        }
        $c = $trace->context;
        $findings = array_merge($trace->findings, $trace->observations);
        $mode = config('security.emergency_disable') ? 'monitor' : $trace->mode;
        $settings = $trace->settings;
        try {
            $status = $response->getStatusCode();
            $window = (int) config('security.behaviour.window');
            if (! $trace->enforced && in_array($status, [401, 403, 404, 419])) {
                $n = $this->state->hit('response:'.$c->identity.':'.$status, $window);
                $threshold = $status === 404 ? config('security.behaviour.not_found') : config('security.behaviour.failures');
                if ($n >= $threshold) {
                    $category = match ($status) {
                        404 => 'enumeration',
                        403 => 'authorization_failure',
                        419 => 'csrf_failure',
                        default => 'authentication_failure',
                    };
                    $findings[] = new Finding('behaviour.'.$status, $category, 60, .9, 'response');
                }
            }
            if (config('security.response.inspect') && ! $response instanceof StreamedResponse && ! $response instanceof BinaryFileResponse && str_contains((string) $response->headers->get('Content-Type'), 'text/') && strlen((string) $response->getContent()) <= config('security.response.max_bytes')) {
                if (preg_match('/(?:APP_KEY=|-----BEGIN (?:RSA )?PRIVATE KEY-----|SQLSTATE\[)/', (string) $response->getContent())) {
                    $findings[] = new Finding('response.disclosure', 'information_disclosure', 90, .9, 'response');
                }
            }
            if ($findings !== [] && ! $trace->threatCounted) {
                $this->state->hit('metric:threats', 86400);
                $trace->threatCounted = true;
            }
            $decision = $this->decide($c, $findings, $mode, $settings);
            // Post-response signals are observations; retain any actual earlier enforcement.
            $observed = new Decision($decision->score, $trace->enforced ? $trace->action : ($findings === [] ? 'allow' : 'monitor'), $decision->findings, $decision->retryAfter, array_replace($decision->explanation, ['recommended_action' => $decision->action, 'response_status' => $status, 'enforced' => $trace->enforced]));
            $this->safeRecord($c, $observed);
        } catch (\Throwable $e) {
            Log::error('Security Shield response inspection failed', ['exception' => $e::class]);
        }

        return $this->headers($response);
    }

    private function inspect(Request $request): InspectionTrace|Response|null
    {
        $mode = config('security.emergency_disable') ? 'monitor' : $this->state->mode();
        $request->attributes->set('_shield_effective_mode', $mode);
        if ($mode === 'disabled') {
            return null;
        }
        try {
            $c = RequestContext::from($request, $this->tenants, $this->redactor, false);
        } catch (\Throwable $error) {
            throw new ControlUnavailable('context', $error);
        }
        $request->attributes->set('_shield_initial_identity', $c->identity);
        foreach (config('security.except', []) as $pattern) {
            if (PathMatcher::matches($pattern, $c->path)) {
                $request->attributes->set('_shield_exempt', true);

                return null;
            }
        }
        try {
            $settings = app(PolicyBoundary::class)->constrain($c, app(RequestPolicyResolver::class)->resolve($c), $mode);
        } catch (\Throwable $error) {
            throw new ControlUnavailable('policy', $error);
        }
        $mode = config('security.emergency_disable') ? 'monitor' : ($settings['mode'] ?? $mode);
        $request->attributes->set('_shield_effective_mode', $mode);
        if ($mode === 'disabled') {
            return null;
        }
        $this->state->hit('metric:inspected', 86400);
        $findings = $this->registry->inspect($c);
        $findings = array_merge($findings, $this->identityFindings($c));
        // Trust suppresses automatic restrictions, never mandatory global rate budgets.
        if (config('security.rate.enabled')) {
            $rate = app(RequestRateLimiter::class)->inspect($c, $settings);
            $request->attributes->set('_shield_rate_leases', $rate['leases']);
            $findings = array_merge($findings, $rate['findings']);
            if ($rate['retry_after'] > 0) {
                $settings['_rate_retry_after'] = $rate['retry_after'];
            }
        }
        $findings = array_merge($findings, $this->policyFindings($c, $settings));
        $trace = new InspectionTrace($c, $findings, $mode, $settings);
        $request->attributes->set('_shield_trace', $trace);
        $decision = $this->decide($c, $findings, $mode, $settings);
        if ($findings) {
            $this->state->hit('metric:threats', 86400);
            $trace->threatCounted = true;
        }
        if (in_array($decision->action, ['block', 'limit'])) {
            $this->state->hit('metric:'.$decision->action, 86400);
            $this->safeRecord($c, $decision);
            if (config('security.firewall.auto_block') && $decision->score >= 75 && ! $this->firewall->trusted($c->ip, $c->tenant) && $this->state->hit('violations:'.$c->identity, 300) >= config('security.firewall.violations')) {
                $this->firewall->block('ip', $c->ip, max(1, (int) config('security.firewall.duration')), $c->tenant, 'automatic repeated high-risk violations');
            }

            return $this->headers(new Response('Request rejected by security policy.', $decision->action === 'limit' ? 429 : 403, ['Content-Type' => 'text/plain', 'Retry-After' => (string) $decision->retryAfter]));
        }

        return $trace;
    }

    private function policyFindings(RequestContext $c, array $settings): array
    {
        $request = $c->request;
        $findings = [];
        if (isset($settings['methods']) && ! in_array($request->method(), $settings['methods'])) {
            $findings[] = new Finding('policy.method', 'protocol', 100, 1, 'method', true);
        }
        if (isset($settings['pagination_max']) && (int) $request->query('per_page', 0) > $settings['pagination_max']) {
            $findings[] = new Finding('api.pagination', 'resource_usage', 80, 1, 'query', true);
        }
        if (isset($settings['content_types']) && ! in_array(strtolower(explode(';', (string) $request->header('Content-Type'))[0]), $settings['content_types'])) {
            $findings[] = new Finding('api.content_type', 'protocol', 80, 1, 'headers', true);
        }
        $findings = array_merge($findings, app(ApiRequestInspector::class)->inspect($c, $settings));

        return $findings;
    }

    private function identityFindings(RequestContext $context): array
    {
        try {
            $request = $context->request;
            $matched = $this->firewall->restricted('ip', $context->ip, $context->tenant);
            $credentials = app(CredentialFingerprints::class);
            $token = $credentials->token($request);
            $tokenKeys = [$context->identity];
            if ($token !== null) {
                $tokenKeys[] = $token;
                $tokenKeys[] = $this->redactor->fingerprint(json_encode([$context->tenant, 'token:'.$token], JSON_THROW_ON_ERROR));
                $raw = $request->bearerToken();
                if ($raw !== null && strlen($raw) <= 256) {
                    $tokenKeys[] = $raw; // Compatibility with earlier explicitly supplied opaque keys.
                }
            }
            foreach (array_unique($tokenKeys) as $key) {
                $matched = $this->firewall->restricted('token', $key, $context->tenant) || $matched;
            }
            if ($context->userId !== null) {
                $matched = $this->firewall->restricted('user', $context->userId, $context->tenant) || $matched;
            }
            $session = $context->afterAuthentication ? $credentials->session($request) : null;
            if ($session !== null) {
                $matched = $this->firewall->restricted('session', $session, $context->tenant) || $matched;
                $raw = $request->session()->getId();
                if (strlen($raw) <= 256) {
                    $matched = $this->firewall->restricted('session', $raw, $context->tenant) || $matched;
                }
            }

            return $matched ? [new Finding('firewall.restricted', 'firewall', 100, 1, 'identity', true)] : [];
        } catch (\Throwable $error) {
            throw new ControlUnavailable('identity', $error);
        }
    }

    private function decide(RequestContext $context, array $findings, string $mode, array $settings): Decision
    {
        return $this->policy instanceof ContextualDecisionPolicy
            ? $this->policy->decideFor($context, $findings, $mode, $settings)
            : $this->policy->decide($findings, $mode);
    }

    private function fallback(Request $request, \Throwable $error): ?Response
    {
        try {
            $contextUnavailable = false;
            try {
                $context = RequestContext::from($request, $this->tenants, $this->redactor, (bool) $request->attributes->get('_shield_identity_inspected'));
            } catch (\Throwable) {
                $context = RequestContext::fallback($request, $this->redactor);
                $contextUnavailable = true;
            }
            $global = (new DefaultRequestPolicyResolver)->resolve($context);
            $mode = config('security.emergency_disable') ? 'monitor' : ($global['mode'] ?? $request->attributes->get('_shield_effective_mode', config('security.mode')));
            foreach (config('security.except', []) as $pattern) {
                if (PathMatcher::matches($pattern, $context->path)) {
                    $request->attributes->set('_shield_exempt', true);

                    return null;
                }
            }
            $findings = iterator_to_array((new SensitiveResourceDetector)->inspect($context));
            $decision = $this->policy->decide($findings, $mode);
            if ($contextUnavailable) {
                $decision = new Decision($decision->score, $decision->action, $decision->findings, $decision->retryAfter, array_replace($decision->explanation, ['context_unavailable' => true]));
            }
            $this->safeRecord($context, $decision);
            if (in_array($decision->action, ['block', 'limit'])) {
                return $this->headers(new Response('Request rejected by security policy.', 403));
            }
            if ($error instanceof ControlUnavailable && in_array($mode, ['protect', 'strict'])) {
                return new Response('Security service unavailable.', 503, ['Retry-After' => '60']);
            }
        } catch (\Throwable $fallbackError) {
            Log::error('Security Shield mandatory inspection unavailable', ['exception' => $fallbackError::class]);
            if (! config('security.emergency_disable') && in_array($request->attributes->get('_shield_effective_mode', config('security.mode')), ['protect', 'strict'], true)) {
                return new Response('Security service unavailable.', 503, ['Retry-After' => '60']);
            }
        }

        return null;
    }

    private function safeRecord(RequestContext $c, Decision $d): void
    {
        try {
            $this->recorder->record($c, $d);
        } catch (\Throwable $e) {
            Log::error('Security Shield incident persistence failed', ['exception' => $e::class]);
        }
    }

    private function headers(Response $response): Response
    {
        foreach (config('security.response.headers', []) as $name => $value) {
            if (config('security.response.overwrite') || ! $response->headers->has($name)) {
                $response->headers->set($name, $value);
            }
        }

        return $response;
    }
}
