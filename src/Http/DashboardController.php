<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Http;

use DevpuraShalin\Security\Services\IncidentDatabase;
use DevpuraShalin\Security\Services\IncidentExportQuery;
use DevpuraShalin\Security\Services\IncidentFilters;
use DevpuraShalin\Security\Services\IncidentManager;
use DevpuraShalin\Security\Services\PrivateExportWorkspace;
use DevpuraShalin\Security\Services\Redactor;
use Illuminate\Contracts\View\View;
use Illuminate\Database\Query\Builder;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\BinaryFileResponse;
use Symfony\Component\HttpFoundation\StreamedResponse;

final class DashboardController
{
    public function stylesheet(): BinaryFileResponse
    {
        return response()->file(__DIR__.'/../../resources/assets/security.css', ['Content-Type' => 'text/css; charset=UTF-8', 'X-Content-Type-Options' => 'nosniff', 'Cache-Control' => 'private, max-age=3600']);
    }

    private function query(Request $request): Builder
    {
        return app(IncidentManager::class)->query($request);
    }

    public function index(Request $request): View
    {
        $query = IncidentFilters::apply($this->query($request), $request->query());

        return app('view')->make('security::dashboard', ['incidents' => $query->paginate(25)->withQueryString()]);
    }

    public function update(Request $request, string $id): RedirectResponse
    {
        app(IncidentManager::class)->update($request, $id);

        return back();
    }

    public function export(Request $request): StreamedResponse
    {
        $query = IncidentFilters::apply(app(IncidentManager::class)->query($request, 'export'), $request->query());
        $format = $request->query('format', 'json');
        abort_unless(is_string($format) && in_array($format, ['csv', 'json'], true), 422, 'Invalid export format.');
        abort_if((clone $query)->count() > 10000, 413, 'Use a private queued export for this result size.');
        $stream = PrivateExportWorkspace::open();
        try {
            $receipt = app(IncidentExportQuery::class)->write($query, $stream, $format, 10000, 33554432, hrtime(true) / 1e9 + 30);
            $actor = $request->user()?->getAuthIdentifier();
            abort_unless(is_int($actor) || is_string($actor), 403);
            IncidentDatabase::connection(true)->table('security_audit_logs')->insert(['actor' => app(Redactor::class)->fingerprint((string) $actor), 'action' => 'incident.export', 'details' => json_encode($receipt + ['format' => $format], JSON_THROW_ON_ERROR), 'created_at' => IncidentDatabase::connection()->raw('CURRENT_TIMESTAMP')]);
            if (! rewind($stream)) {
                throw new \RuntimeException('Cannot rewind private export.');
            }
        } catch (\Throwable $error) {
            fclose($stream);
            throw $error;
        }

        return response()->streamDownload(static function () use ($stream, $receipt) {
            $remaining = $receipt['bytes'];
            $deadline = hrtime(true) / 1e9 + 60;
            try {
                while ($remaining > 0) {
                    if (hrtime(true) / 1e9 >= $deadline) {
                        throw new \RuntimeException('Incident export response deadline expired.');
                    }
                    $chunk = fread($stream, min(65536, $remaining));
                    if ($chunk === false || $chunk === '') {
                        throw new \RuntimeException('Incident export stream incomplete.');
                    }
                    $remaining -= strlen($chunk);
                    echo $chunk;
                }
            } finally {
                fclose($stream);
            }
        }, 'security-incidents.'.$format, ['Content-Type' => $format === 'csv' ? 'text/csv; charset=UTF-8' : 'application/json', 'Content-Length' => (string) $receipt['bytes'], 'Cache-Control' => 'no-store, private', 'X-Content-Type-Options' => 'nosniff', 'Content-Security-Policy' => "sandbox; default-src 'none'"]);
    }
}
