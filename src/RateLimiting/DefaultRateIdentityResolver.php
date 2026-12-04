<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\RateLimiting;

use DevpuraShalin\Security\Contracts\RateIdentityResolver;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Services\Redactor;

final class DefaultRateIdentityResolver implements RateIdentityResolver
{
    public function resolve(RequestContext $context, string $scope): ?string
    {
        return match ($scope) {
            'global' => 'global',
            'ip' => $context->ip,
            'identity' => $context->identity,
            'tenant' => $context->tenant,
            'user' => $context->request->user() ? (string) $context->request->user()->getAuthIdentifier() : null,
            'token' => $context->request->bearerToken() ? app(Redactor::class)->fingerprint($context->request->bearerToken()) : null,
            'session' => $context->request->hasSession() && $context->request->session()->isStarted() ? app(Redactor::class)->fingerprint($context->request->session()->getId()) : null,
            default => null,
        };
    }
}
