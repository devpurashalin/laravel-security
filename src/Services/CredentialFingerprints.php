<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use Illuminate\Http\Request;

final class CredentialFingerprints
{
    public function __construct(private Redactor $redactor) {}

    public function token(Request $request): ?string
    {
        $token = $request->bearerToken();

        return $token !== null && $token !== '' ? $this->redactor->fingerprint($token) : null;
    }

    public function session(Request $request): ?string
    {
        return $request->hasSession() && $request->session()->isStarted()
            ? $this->redactor->fingerprint($request->session()->getId())
            : null;
    }
}
