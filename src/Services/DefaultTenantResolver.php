<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\TenantResolver;
use Illuminate\Http\Request;

final class DefaultTenantResolver implements TenantResolver
{
    public function resolve(Request $request): ?string
    {
        return null;
    }
}
