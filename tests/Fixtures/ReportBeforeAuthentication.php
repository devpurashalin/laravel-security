<?php

namespace DevpuraShalin\Security\Tests\Fixtures;

use Closure;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Services\ApplicationReporter;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final class ReportBeforeAuthentication
{
    public function handle(Request $request, Closure $next): Response
    {
        app(ApplicationReporter::class)->report($request, new Finding('application.observed', 'authorization_signal', 100, 1, 'application', true));

        return $next($request);
    }
}
