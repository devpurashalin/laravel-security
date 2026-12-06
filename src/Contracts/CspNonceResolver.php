<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

use Illuminate\Http\Request;

interface CspNonceResolver
{
    /** Return the same trusted server-generated nonce throughout this request. */
    public function resolve(Request $request): ?string;
}
