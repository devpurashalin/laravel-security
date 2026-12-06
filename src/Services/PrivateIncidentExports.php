<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\IncidentExportStore;
use DevpuraShalin\Security\Contracts\TenantResolver;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Symfony\Component\HttpFoundation\StreamedResponse;

final class PrivateIncidentExports
{
    public function __construct(private IncidentExportStore $store, private TenantResolver $tenants, private Redactor $redactor) {}

    public function request(Request $request): array
    {
        [$tenant,$actor] = $this->authorize($request);
        $format = $request->input('format');
        abort_unless(is_string($format) && in_array($format, ['csv', 'json'], true), 422, 'Invalid export format.');

        return $this->store->request($tenant, $actor, $format, IncidentFilters::validate($request->all()));
    }

    public function status(Request $request, string $id): array
    {
        [$tenant,$actor] = $this->authorize($request);

        return $this->store->find($id, $tenant, $actor) ?? abort(404);
    }

    public function remove(Request $request, string $id): void
    {
        [$tenant,$actor] = $this->authorize($request);
        abort_unless($this->store->find($id, $tenant, $actor) !== null, 404);
        abort_unless($this->store->remove($id, $tenant, $actor), 409, 'Private export is busy.');
    }

    public function download(Request $request, string $id): StreamedResponse
    {
        [$tenant,$actor] = $this->authorize($request);
        $record = $this->store->find($id, $tenant, $actor) ?? abort(404);
        abort_unless($record['state'] === 'ready', 409, 'Private export is not ready.');
        $file = $this->store->open($id, $tenant, $actor);

        return new StreamedResponse(static function () use ($file, $record) {
            $remaining = $record['bytes'];
            $deadline = hrtime(true) / 1e9 + 60;
            try {
                while ($remaining > 0) {
                    if (hrtime(true) / 1e9 >= $deadline) {
                        throw new \RuntimeException('Private export download deadline expired.');
                    }
                    $chunk = fread($file->stream(), min(65536, $remaining));
                    if ($chunk === false || $chunk === '') {
                        throw new \RuntimeException('Private export download incomplete.');
                    }
                    $remaining -= strlen($chunk);
                    echo $chunk;
                }
            } finally {
                $file->close();
            }
        }, 200, ['Content-Type' => $record['format'] === 'csv' ? 'text/csv; charset=UTF-8' : 'application/json', 'Content-Length' => (string) $record['bytes'], 'Content-Disposition' => 'attachment; filename="security-export-'.$id.'.'.$record['format'].'"', 'Cache-Control' => 'no-store, private', 'X-Content-Type-Options' => 'nosniff', 'Content-Security-Policy' => "sandbox; default-src 'none'"]);
    }

    private function authorize(Request $request): array
    {
        abort_unless(config('security.incidents.exports.enabled') === true, 404);
        $tenant = $this->tenants->resolve($request);
        Gate::forUser($request->user())->authorize(config('security.dashboard.incident_export_gate', 'exportSecurityIncidents'), [$tenant]);
        $actor = $request->user()?->getAuthIdentifier();
        abort_unless(is_string($actor) || is_int($actor), 403);

        return [$tenant, $this->redactor->fingerprint((string) $actor)];
    }
}
