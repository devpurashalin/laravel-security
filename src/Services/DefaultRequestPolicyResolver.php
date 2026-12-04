<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\RequestPolicyResolver;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Support\PathMatcher;

final class DefaultRequestPolicyResolver implements RequestPolicyResolver
{
    public function resolve(RequestContext $context): array
    {
        $settings = [];
        foreach (config('security.policies', []) as $pattern => $policy) {
            if (PathMatcher::matches($pattern, $context->path)) {
                $settings = array_replace($settings, $policy);
                if (isset($policy['rate']) || isset($policy['rate_windows']) || isset($policy['concurrency'])) {
                    $settings['_security_endpoint'] = $pattern;
                }
            }
        }

        return $settings;
    }
}
