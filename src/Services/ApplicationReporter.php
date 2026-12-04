<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\DecisionPolicy;
use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Data\Decision;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\InspectionTrace;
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
        $trace = $request->attributes->get('_shield_trace');
        if ($trace instanceof InspectionTrace) {
            $trace->observations[] = $finding;

            return;
        }
        $context = RequestContext::from($request, app(TenantResolver::class), app(Redactor::class));
        $state = app(State::class);
        $mode = config('security.emergency_disable') ? 'monitor' : $state->mode();
        if ($mode === 'disabled') {
            return;
        }
        $decision = app(DecisionPolicy::class)->decide([$finding], $mode);
        app(IncidentRecorder::class)->record($context, new Decision($decision->score, 'monitor', $decision->findings, $decision->retryAfter, array_replace($decision->explanation, ['enforced' => false, 'recommended_action' => $decision->action, 'source' => 'application_report'])));
    }
}
