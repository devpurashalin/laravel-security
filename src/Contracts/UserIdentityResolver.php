<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

use Illuminate\Http\Request;

interface UserIdentityResolver
{
    /** Return a verified, stable user key; never infer identity from unverified client fields. */
    public function resolve(Request $request): ?string;
}
