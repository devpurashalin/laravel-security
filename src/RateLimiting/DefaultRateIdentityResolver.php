<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\RateLimiting;

use DevpuraShalin\Security\Contracts\RateIdentityResolver;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Services\CredentialFingerprints;

final class DefaultRateIdentityResolver implements RateIdentityResolver
{
    public function resolve(RequestContext $context, string $scope): ?string
    {
        return match ($scope) {
            'global' => 'global',
            'ip' => $context->ip,
            'identity' => $context->identity,
            'tenant' => $context->tenant,
            'user' => $context->userId,
            'token' => app(CredentialFingerprints::class)->token($context->request),
            'session' => app(CredentialFingerprints::class)->session($context->request),
            default => null,
        };
    }
}
