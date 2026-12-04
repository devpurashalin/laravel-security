<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\IncidentStore;
use DevpuraShalin\Security\Data\Decision;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Jobs\PersistIncident;

final class IncidentRecorder
{
    public function __construct(private Redactor $redactor) {}

    public function record(RequestContext $c, Decision $d): void
    {
        if ($d->findings === []) {
            return;
        }
        // No raw path segments, query, user-agent, or finding evidence are persisted by default.
        $route = $c->request->route();
        $data = ['id' => bin2hex(random_bytes(16)), 'application' => config('security.application'), 'tenant' => $c->tenant, 'correlation' => $c->correlation, 'identity' => $c->identity, 'ip' => config('security.privacy.ip') === 'plain' ? $c->ip : $this->redactor->fingerprint($c->ip), 'method' => $c->request->method(), 'path_hash' => $this->redactor->fingerprint($c->path), 'route' => is_object($route) ? $route->getName() : null, 'explanation' => $d->explanation, 'score' => $d->score, 'action' => $d->action, 'rules' => array_map(fn ($f) => array_diff_key($f->jsonSerialize(), ['evidence' => true]), $d->findings), 'occurred_at' => gmdate('c')];
        $data = $this->redactor->clean($data);
        if (config('security.incidents.queue')) {
            dispatch((new PersistIncident($data))->onConnection(config('security.incidents.connection'))->onQueue(config('security.incidents.queue_name')));
        } else {
            app(IncidentStore::class)->record($data);
        }
    }
}
