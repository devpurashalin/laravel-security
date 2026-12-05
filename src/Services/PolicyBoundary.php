<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;

final class PolicyBoundary
{
    public function constrain(RequestContext $context, array $requested, string $runtimeMode): array
    {
        $global = (new DefaultRequestPolicyResolver)->resolve($context);
        $effective = array_replace($global, $requested);
        $ranks = ['disabled' => 0, 'monitor' => 1, 'protect' => 2, 'strict' => 3];
        $floor = $global['mode'] ?? $runtimeMode;
        $candidate = $effective['mode'] ?? $floor;
        if (! isset($ranks[$floor],$ranks[$candidate])) {
            throw new ControlUnavailable('policy');
        }
        $effective['mode'] = $ranks[$candidate] < $ranks[$floor] ? $floor : $candidate;
        foreach (['methods', 'content_types'] as $key) {
            if (isset($effective[$key])) {
                $effective[$key] = array_values(array_intersect($global[$key] ?? config('security.'.$key), $effective[$key]));
            }
        }
        foreach (['rate', 'pagination_max', 'max_bytes'] as $key) {
            if (isset($global[$key],$effective[$key])) {
                $effective[$key] = min($global[$key], $effective[$key]);
            }
        }
        if (($global['concurrency'] ?? 0) > 0) {
            $effective['concurrency'] = ($effective['concurrency'] ?? 0) > 0 ? min($global['concurrency'], $effective['concurrency']) : $global['concurrency'];
            $effective['lease_seconds'] = max($global['lease_seconds'] ?? 120, $effective['lease_seconds'] ?? 120);
        }
        if (isset($effective['rate'])) {
            $effective['window'] = max((int) ($global['window'] ?? config('security.rate.window')), (int) ($effective['window'] ?? config('security.rate.window')));
        }
        if (isset($global['required_json'])) {
            $effective['required_json'] = array_values(array_unique(array_merge($global['required_json'], $effective['required_json'] ?? [])));
        }
        if (isset($effective['thresholds'])) {
            $global['thresholds'] = array_replace(config('security.thresholds'), $global['thresholds'] ?? []);
            foreach ($global['thresholds'] as $key => $value) {
                $effective['thresholds'][$key] = min($value, $effective['thresholds'][$key] ?? $value);
            }
        }

        if (isset($global['webhook'])) {
            if (($effective['webhook'] ?? null) !== $global['webhook']) {
                throw new ControlUnavailable('webhook_policy');
            }
        }

        if (isset($global['idempotency'])) {
            if (! is_array($global['idempotency']) || ! is_array($effective['idempotency'] ?? null)) {
                throw new ControlUnavailable('idempotency_policy');
            }
            foreach ([$global['idempotency'], $requested['idempotency'] ?? []] as $idempotency) {
                if (! is_array($idempotency) || array_diff(array_keys($idempotency), ['required', 'seconds']) !== [] || (isset($idempotency['required']) && ! is_bool($idempotency['required'])) || (isset($idempotency['seconds']) && (! is_int($idempotency['seconds']) || $idempotency['seconds'] < 60 || $idempotency['seconds'] > 604800))) {
                    throw new ControlUnavailable('idempotency_policy');
                }
            }
            $effective['idempotency'] = array_replace($global['idempotency'], $effective['idempotency']);
            $effective['idempotency']['required'] = ($global['idempotency']['required'] ?? true) || ($effective['idempotency']['required'] ?? true);
            $effective['idempotency']['seconds'] = max($global['idempotency']['seconds'] ?? config('security.api.idempotency.seconds'), $effective['idempotency']['seconds'] ?? config('security.api.idempotency.seconds'));
        }

        $effective['_security_schemas'] = [];
        $effective['_security_graphql'] = [];
        foreach ([$global, $requested] as $source) {
            if (array_key_exists('json_schema', $source) && ! in_array($source['json_schema'], $effective['_security_schemas'], true)) {
                $effective['_security_schemas'][] = $source['json_schema'];
            }
            if (array_key_exists('graphql', $source)) {
                if (! is_array($source['graphql'])) {
                    throw new ControlUnavailable('api_policy');
                }
                if (! in_array($source['graphql'], $effective['_security_graphql'], true)) {
                    $effective['_security_graphql'][] = $source['graphql'];
                }
            }
        }
        if (isset($global['api_versions'])) {
            $effective['api_versions'] = array_values(array_intersect($global['api_versions'], $effective['api_versions'] ?? []));
        }

        $effective['_security_endpoint'] = $global['_security_endpoint'] ?? $context->path;
        if (isset($global['rate_windows'])) {
            $windows = [];
            foreach (array_merge($global['rate_windows'], $effective['rate_windows'] ?? []) as $window) {
                $key = $window['algorithm'].':'.$window['seconds'];
                if (! isset($windows[$key]) || $window['limit'] < $windows[$key]['limit']) {
                    $windows[$key] = $window;
                }
            }
            $effective['rate_windows'] = array_values($windows);
        }

        return $effective;
    }
}
