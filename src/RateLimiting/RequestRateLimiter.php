<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\RateLimiting;

use DevpuraShalin\Security\Contracts\RateIdentityResolver;
use DevpuraShalin\Security\Contracts\RateLimiter;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Support\PathMatcher;

final class RequestRateLimiter
{
    public function __construct(private RateLimiter $limiter, private RateIdentityResolver $identities) {}

    public function inspect(RequestContext $context, array $settings, string $phase = 'request', ?string $previousIdentity = null): array
    {
        try {
            return $this->evaluate($context, $settings, $phase, $previousIdentity);
        } catch (ControlUnavailable $error) {
            throw $error;
        } catch (\Throwable $error) {
            throw new ControlUnavailable('rate_policy', $error);
        }
    }

    private function evaluate(RequestContext $context, array $settings, string $phase, ?string $previousIdentity): array
    {
        if (! config('security.rate.enabled')) {
            return ['findings' => [], 'leases' => [], 'retry_after' => 0];
        }
        if (! in_array($phase, ['request', 'authenticated'], true)) {
            throw new ControlUnavailable('rate_phase');
        }
        $window = (int) config('security.rate.window');
        $profiles = [
            ['id' => 'ip', 'scope' => 'ip', 'global' => true, 'windows' => config('security.rate.ip_windows') ?: [['algorithm' => 'fixed', 'seconds' => $window, 'limit' => (int) config('security.rate.ip_attempts', 300)]]],
            ['id' => 'identity', 'scope' => 'identity', 'windows' => config('security.rate.windows') ?: [['algorithm' => 'fixed', 'seconds' => $window, 'limit' => (int) config('security.rate.attempts')]]],
        ];
        if ($phase === 'authenticated') {
            // The IP budget is never counted again. Newly authenticated principals get
            // their own required identity budget; unchanged identities are counted once.
            $profiles = $previousIdentity === $context->identity ? [] : [$profiles[1]];
        }
        if ($phase === 'request' && (isset($settings['rate']) || ! empty($settings['rate_windows']) || (isset($settings['concurrency']) && $settings['concurrency'] !== 0))) {
            $profiles[] = ['id' => 'endpoint', 'scope' => 'identity', 'key' => $settings['_security_endpoint'] ?? $context->path, 'windows' => array_merge(isset($settings['rate']) ? [['algorithm' => 'fixed', 'seconds' => (int) ($settings['window'] ?? $window), 'limit' => (int) $settings['rate']]] : [], $settings['rate_windows'] ?? []), 'concurrency' => $settings['concurrency'] ?? 0, 'lease_seconds' => $settings['lease_seconds'] ?? 120];
        }
        if (count(config('security.rate.profiles', [])) > 13) {
            throw new ControlUnavailable('rate_policy');
        }
        foreach (config('security.rate.profiles', []) as $id => $profile) {
            if (! is_string($id) || ! preg_match('/^[a-zA-Z0-9_.-]{1,80}$/D', $id) || ! is_array($profile)) {
                throw new ControlUnavailable('rate_policy');
            }
            $profilePhase = $profile['phase'] ?? (in_array($profile['scope'] ?? 'identity', ['user', 'session'], true) ? 'authenticated' : 'request');
            if (! in_array($profilePhase, ['request', 'authenticated'], true)) {
                throw new ControlUnavailable('rate_phase');
            }
            if ($profilePhase === $phase && PathMatcher::matches($profile['path'] ?? '*', $context->path) && (! isset($profile['methods']) || in_array($context->request->method(), $profile['methods'], true))) {
                $profiles[] = array_merge($profile, ['id' => 'profile.'.$id]);
            }
        }
        if (count($profiles) > 16) {
            throw new ControlUnavailable('rate_policy');
        }
        $findings = [];
        $leases = [];
        $retry = 0;
        try {
            foreach ($profiles as $profile) {
                $scope = $profile['scope'] ?? 'identity';
                // Required global IP/identity budgets cannot be changed by an extension resolver.
                $identity = match ($profile['id']) {
                    'ip' => $context->ip,
                    'identity', 'endpoint' => $context->identity,
                    default => $this->identities->resolve($context, $scope),
                };
                if ($identity === null) {
                    $missing = $profile['missing'] ?? 'ip';
                    if ($missing === 'skip') {
                        continue;
                    }
                    if ($missing !== 'ip') {
                        throw new ControlUnavailable('rate_identity');
                    }
                    $identity = $context->ip;
                    $scope = 'fallback_ip';
                }
                $subject = json_encode([$profile['id'], ($profile['global'] ?? false) ? null : $context->tenant, $scope, $identity, $profile['key'] ?? null], JSON_THROW_ON_ERROR);
                $result = $this->limiter->consume($subject, $profile['windows'] ?? [], $profile['concurrency'] ?? 0, $profile['lease_seconds'] ?? 120);
                if ($result->lease !== null) {
                    $leases[] = $result->lease;
                }
                if (! $result->allowed) {
                    $findings[] = new Finding($profile['id'] === 'identity' ? 'rate.frequency' : 'rate.'.$profile['id'], $result->reason === 'capacity' ? 'rate_capacity' : 'rate_limit', 60, 1, 'budget');
                    $retry = max($retry, $result->retryAfter);
                }
            }
        } catch (\Throwable $error) {
            $this->release($leases);
            throw new ControlUnavailable('rate_limit', $error);
        }

        return ['findings' => $findings, 'leases' => $leases, 'retry_after' => $retry];
    }

    public function release(array $leases): void
    {
        $failure = null;
        foreach ($leases as $lease) {
            try {
                $this->limiter->release($lease);
            } catch (\Throwable $error) {
                $failure = $error;
            }
        }
        if ($failure !== null) {
            throw new ControlUnavailable('rate_permit_release', $failure);
        }
    }
}
