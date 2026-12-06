<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\DecisionPolicy;
use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Data\Decision;
use DevpuraShalin\Security\Data\RequestContext;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final class ResponseLifecycle
{
    public function __construct(private ResponseSecurity $security, private OperationalReporter $reporter, private Redactor $redactor) {}

    public function complete(Request $request, Response $response): void
    {
        try {
            if (config('security.enabled') !== true || $request->attributes->get('_shield_exempt')) {
                return;
            }
            $mode = $request->attributes->get('_shield_effective_mode');
            if ($mode === null) {
                if (config('security.middleware') !== true) {
                    return;
                }
                $mode = config('security.emergency_disable') ? 'monitor' : app(State::class)->mode();
            }
            if ($mode === 'disabled') {
                return;
            }
            $this->security->apply($request, $response);
            if ($this->security->wasInspected($request)) {
                return;
            }
            // Laravel renders host exceptions outside the middleware pipeline.
            // Observe the final response without catching/replacing the host error.
            $findings = $this->security->findings($request, $response);
            if ($findings === []) {
                return;
            }
            $base = RequestContext::fallback($request, $this->redactor);
            $tenant = app(TenantResolver::class)->resolve($request);
            if ($tenant !== null && ($tenant === '' || strlen($tenant) > 255 || preg_match('//u', $tenant) !== 1 || preg_match('/[\x00-\x1f\x7f]/', $tenant))) {
                throw new \RuntimeException('Trusted response tenant unavailable.');
            }
            $context = new RequestContext($request, $base->path, '', $base->ip, $tenant, $this->redactor->fingerprint(json_encode([$tenant, $base->identity], JSON_THROW_ON_ERROR)), $base->correlation, $base->ambiguous, '', false);
            $decision = app(DecisionPolicy::class)->decide($findings, 'monitor');
            app(State::class)->hit('metric:threats', 86400);
            app(IncidentRecorder::class)->record($context, new Decision($decision->score, 'monitor', $decision->findings, $decision->retryAfter,
                array_replace($decision->explanation, ['response_status' => $response->getStatusCode(), 'enforced' => false, 'phase' => 'rendered_response', 'recommended_action' => $decision->action])));
        } catch (\Throwable $error) {
            $this->reporter->error('response.lifecycle_unavailable', $error);
        } finally {
            $this->security->finish($request);
        }
    }
}
