<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\RequestPolicyResolver;
use DevpuraShalin\Security\Data\RequestContext;

final class DefaultRequestPolicyResolver implements RequestPolicyResolver
{
    public function resolve(RequestContext $context): array
    {
        $settings = [];
        foreach (config('security.policies', []) as $pattern => $policy) {
            if (fnmatch($pattern, $context->path)) {
                $settings = array_replace($settings, $policy);
            }
        }

        return $settings;
    }
}
