<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Http;

use DevpuraShalin\Security\Contracts\TenantResolver;
use Illuminate\Contracts\View\View;
use Illuminate\Database\Query\Builder;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;
use Symfony\Component\HttpFoundation\StreamedResponse;

final class DashboardController
{
    private function query(Request $request): Builder
    {
        Gate::authorize(config('security.dashboard.gate'));
        $tenant = app(TenantResolver::class)->resolve($request);

        return DB::table('security_incidents')->where('tenant', $tenant);
    }

    public function index(Request $request): View
    {
        $query = $this->query($request);
        $data = $request->validate(['status' => 'nullable|in:open,reviewed,resolved', 'score' => 'nullable|integer|min:0|max:100']);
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
        $query = $this->query($request)->where('id', $id);
        abort_unless((clone $query)->exists(), 404);
        $data = $request->validate(['status' => 'required|in:reviewed,resolved', 'resolution' => 'required|string|max:2000']);
        DB::transaction(function () use ($query, $data, $request, $id) {
            $query->update($data);
            DB::table('security_audit_logs')->insert(['actor' => (string) $request->user()->getAuthIdentifier(), 'action' => 'incident.update', 'details' => json_encode(['id' => $id, 'status' => $data['status']]), 'created_at' => now()]);
        });

        return back();
    }

    public function export(Request $request): StreamedResponse
    {
        $query = $this->query($request)->orderBy('id')->limit(10000);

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
