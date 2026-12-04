<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Data\Finding;
use Illuminate\Auth\Events\Failed;
use Illuminate\Support\Facades\Log;

final class AuthenticationListener
{
    public function handle(Failed $event): void
    {
        if (! app()->bound('request')) {
            return;
        }
        try {
            app(ApplicationReporter::class)->report(request(), new Finding('auth.failed', 'authentication_failure', 35, .9, 'authentication'));
        } catch (\Throwable $e) {
            Log::error('Security Shield authentication monitoring failed', ['exception' => $e::class]);
        }
    }
}
