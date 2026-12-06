<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Http;

use DevpuraShalin\Security\Services\PrivateIncidentExports;
use Illuminate\Contracts\View\View;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\StreamedResponse;

final class IncidentExportController
{
    public function request(Request $request, PrivateIncidentExports $exports): JsonResponse|RedirectResponse
    {
        $record = $exports->request($request);

        return $request->expectsJson() ? response()->json($record, 202) : redirect()->route('security.exports.show', $record['id'], 303);
    }

    public function show(Request $request, string $id, PrivateIncidentExports $exports): JsonResponse|View
    {
        $record = $exports->status($request, $id);

        return $request->expectsJson() ? response()->json($record) : view('security::export', ['export' => $record]);
    }

    public function download(Request $request, string $id, PrivateIncidentExports $exports): StreamedResponse
    {
        return $exports->download($request, $id);
    }

    public function remove(Request $request, string $id, PrivateIncidentExports $exports): JsonResponse|RedirectResponse
    {
        $exports->remove($request, $id);

        return $request->expectsJson() ? response()->json(['removed' => true]) : redirect()->route('security.dashboard');
    }
}
