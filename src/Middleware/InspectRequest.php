<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Middleware;

use Closure;
use DevpuraShalin\Security\Contracts\ContextualDecisionPolicy;
use DevpuraShalin\Security\Contracts\DecisionPolicy;
use DevpuraShalin\Security\Contracts\RequestPolicyResolver;
use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Data\Decision;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Detectors\SensitiveResourceDetector;
use DevpuraShalin\Security\Engine\Registry;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Firewall\Firewall;
use DevpuraShalin\Security\RateLimiting\RequestRateLimiter;
use DevpuraShalin\Security\Services\DefaultRequestPolicyResolver;
use DevpuraShalin\Security\Services\IncidentRecorder;
use DevpuraShalin\Security\Services\PolicyBoundary;
use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Services\State;
use DevpuraShalin\Security\Support\PathMatcher;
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
        try {
            return $this->run($request, $next);
        } finally {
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

    private function run(Request $request, Closure $next): Response
    {
        $inspection = null;
        try {
            $inspection = $this->inspect($request);
        } catch (\Throwable $e) {
            Log::error('Security Shield inspection failed', ['exception' => $e::class]);
            $fallback = $this->fallback($request, $e);
            if ($fallback !== null) {
                return $fallback;
            }
            if (config('security.failure') === 'closed' && ! config('security.emergency_disable')) {
                return new Response('Security service unavailable.', 503, ['Retry-After' => '60']);
            }
        }
        if ($inspection instanceof Response) {
            return $inspection;
        }
        // Never call the host application inside a package exception handler.
        $response = $next($request);
        if ($inspection === null) {
            return $response;
        }
        [$c,$findings,$mode,$settings] = $inspection;
        try {
            $status = $response->getStatusCode();
            $window = (int) config('security.behaviour.window');
            if (in_array($status, [401, 403, 404, 419])) {
                $n = $this->state->hit('response:'.$c->identity.':'.$status, $window);
                $threshold = $status === 404 ? config('security.behaviour.not_found') : config('security.behaviour.failures');
                if ($n >= $threshold) {
                    $findings[] = new Finding('behaviour.'.$status, $status === 404 ? 'enumeration' : 'authentication_failure', 60, .9, 'response');
                }
            }
            if (config('security.response.inspect') && ! $response instanceof StreamedResponse && ! $response instanceof BinaryFileResponse && str_contains((string) $response->headers->get('Content-Type'), 'text/') && strlen((string) $response->getContent()) <= config('security.response.max_bytes')) {
                if (preg_match('/(?:APP_KEY=|-----BEGIN (?:RSA )?PRIVATE KEY-----|SQLSTATE\[)/', (string) $response->getContent())) {
                    $findings[] = new Finding('response.disclosure', 'information_disclosure', 90, .9, 'response');
                }
            }
            $decision = $this->decide($c, $findings, $mode, $settings);
            // The host response has already happened: record observation, never a fictitious block.
            $observed = new Decision($decision->score, $findings === [] ? 'allow' : 'monitor', $decision->findings, $decision->retryAfter, array_replace($decision->explanation, ['recommended_action' => $decision->action, 'response_status' => $status, 'enforced' => false]));
            $this->safeRecord($c, $observed);
        } catch (\Throwable $e) {
            Log::error('Security Shield response inspection failed', ['exception' => $e::class]);
        }

        return $this->headers($response);
    }

    private function inspect(Request $request): array|Response|null
    {
        $mode = config('security.emergency_disable') ? 'monitor' : $this->state->mode();
        $request->attributes->set('_shield_effective_mode', $mode);
        if ($mode === 'disabled') {
            return null;
        }
        try {
            $c = RequestContext::from($request, $this->tenants, $this->redactor);
        } catch (\Throwable $error) {
            throw new ControlUnavailable('context', $error);
        }
        foreach (config('security.except', []) as $pattern) {
            if (PathMatcher::matches($pattern, $c->path)) {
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
        // Denies always precede trust: a tenant or trusted IP cannot override a global restriction.
        if ($this->firewall->restricted('ip', $c->ip, $c->tenant) || $this->firewall->restricted('token', $c->identity, $c->tenant) || ($request->user() && $this->firewall->restricted('user', (string) $request->user()->getAuthIdentifier(), $c->tenant))) {
            $findings[] = new Finding('firewall.restricted', 'firewall', 100, 1, 'identity', true);
        }
        // Trust suppresses automatic restrictions, never mandatory global rate budgets.
        if (config('security.rate.enabled')) {
            $rate = app(RequestRateLimiter::class)->inspect($c, $settings);
            $request->attributes->set('_shield_rate_leases', $rate['leases']);
            $findings = array_merge($findings, $rate['findings']);
            if ($rate['retry_after'] > 0) {
                $settings['_rate_retry_after'] = $rate['retry_after'];
            }
        }
        if (isset($settings['methods']) && ! in_array($request->method(), $settings['methods'])) {
            $findings[] = new Finding('policy.method', 'protocol', 100, 1, 'method', true);
        }
        if (isset($settings['pagination_max']) && (int) $request->query('per_page', 0) > $settings['pagination_max']) {
            $findings[] = new Finding('api.pagination', 'resource_usage', 80, 1, 'query', true);
        }
        if (isset($settings['content_types']) && ! in_array(strtolower(explode(';', (string) $request->header('Content-Type'))[0]), $settings['content_types'])) {
            $findings[] = new Finding('api.content_type', 'protocol', 80, 1, 'headers', true);
        }
        if (isset($settings['required_json']) && strlen($c->body) <= config('security.limits.inspect_bytes')) {
            $json = json_decode($c->body, true, (int) config('security.limits.json_depth'));
            foreach ($settings['required_json'] as $key) {
                if (! is_array($json) || ! array_key_exists($key, $json)) {
                    $findings[] = new Finding('api.json_policy', 'structure', 80, 1, 'body', true);
                    break;
                }
            }
        }
        $decision = $this->decide($c, $findings, $mode, $settings);
        if ($findings) {
            $this->state->hit('metric:threats', 86400);
        }
        if (in_array($decision->action, ['block', 'limit'])) {
            $this->state->hit('metric:'.$decision->action, 86400);
            $this->safeRecord($c, $decision);
            if (config('security.firewall.auto_block') && $decision->score >= 75 && ! $this->firewall->trusted($c->ip, $c->tenant) && $this->state->hit('violations:'.$c->identity, 300) >= config('security.firewall.violations')) {
                $this->firewall->block('ip', $c->ip, max(1, (int) config('security.firewall.duration')), $c->tenant, 'automatic repeated high-risk violations');
            }

            return $this->headers(new Response('Request rejected by security policy.', $decision->action === 'limit' ? 429 : 403, ['Content-Type' => 'text/plain', 'Retry-After' => (string) $decision->retryAfter]));
        }

        return [$c, $findings, $mode, $settings];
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
                $context = RequestContext::from($request, $this->tenants, $this->redactor);
            } catch (\Throwable) {
                $context = RequestContext::fallback($request, $this->redactor);
                $contextUnavailable = true;
            }
            $global = (new DefaultRequestPolicyResolver)->resolve($context);
            $mode = config('security.emergency_disable') ? 'monitor' : ($global['mode'] ?? $request->attributes->get('_shield_effective_mode', config('security.mode')));
            foreach (config('security.except', []) as $pattern) {
                if (PathMatcher::matches($pattern, $context->path)) {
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
