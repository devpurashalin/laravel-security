<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\DecisionPolicy;
use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\RequestContext;
use Illuminate\Http\Request;

final class ApplicationReporter
{
    /** For authorization, OTP, token revocation and business-rule integrations. Evidence is not persisted. */
    public function report(Request $request, Finding $finding): void
    {
        if (! config('security.enabled')) {
            return;
        }
        $context = RequestContext::from($request, app(TenantResolver::class), app(Redactor::class));
        $state = app(State::class);
        $mode = config('security.emergency_disable') ? 'monitor' : $state->mode();
        if ($mode === 'disabled') {
            return;
        }
        app(IncidentRecorder::class)->record($context, app(DecisionPolicy::class)->decide([$finding], $mode));
    }
}
