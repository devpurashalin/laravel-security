<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Http;

use DevpuraShalin\Security\Services\IncidentManager;
use Illuminate\Contracts\View\View;
use Illuminate\Database\Query\Builder;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\StreamedResponse;

final class DashboardController
{
    private function query(Request $request): Builder
    {
        return app(IncidentManager::class)->query($request);
    }

    public function index(Request $request): View
    {
        $query = $this->query($request);
        $data = $request->validate(['status' => 'nullable|in:open,reviewed,'.implode(',', IncidentManager::STATUSES), 'score' => 'nullable|integer|min:0|max:100']);
        if (! empty($data['status'])) {
            $query->where('status', $data['status']);
        }
        if (isset($data['score'])) {
            $query->where('score', '>=', $data['score']);
        }

        return app('view')->make('security::dashboard', ['incidents' => $query->orderByDesc('last_seen')->paginate(25)->withQueryString()]);
    }

    public function update(Request $request, string $id): RedirectResponse
    {
        app(IncidentManager::class)->update($request, $id);

        return back();
    }

    public function export(Request $request): StreamedResponse
    {
        $query = app(IncidentManager::class)->query($request, 'export')->orderBy('id')->limit(10000);

        return response()->streamDownload(function () use ($query) {
            echo '[';
            $separator = '';
            foreach ($query->cursor() as $row) {
                echo $separator.json_encode($row, JSON_HEX_TAG | JSON_THROW_ON_ERROR);
                $separator = ',';
            } echo ']';
        }, 'security-incidents.json', ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store']);
    }
}
