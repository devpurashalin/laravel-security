<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final class EnforceIdentity
{
    public function __construct(private InspectRequest $inspector) {}

    public function handle(Request $request, Closure $next): Response
    {
        return $this->inspector->identity($request, $next);
    }
}
