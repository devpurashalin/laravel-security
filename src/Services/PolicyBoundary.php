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

        return $effective;
    }
}
