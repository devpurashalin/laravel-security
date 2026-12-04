<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

use Illuminate\Http\Request;

interface TenantResolver
{
    public function resolve(Request $request): ?string;
}
