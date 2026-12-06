<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\CspNonceResolver;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Vite;

final class DefaultCspNonceResolver implements CspNonceResolver
{
    public function resolve(Request $request): ?string
    {
        if (config('security.response.csp.nonce_source', 'request') === 'vite') {
            return class_exists(\Illuminate\Foundation\Vite::class) ? Vite::cspNonce() : null;
        }
        $value = $request->attributes->get(config('security.response.csp.nonce_attribute', '_security_csp_nonce'));

        return is_string($value) ? $value : null;
    }
}
