<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\TenantResolver;
use Illuminate\Database\Query\Builder;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Validator;

final class IncidentManager
{
    public const STATUSES = ['new', 'under_review', 'confirmed', 'false_positive', 'resolved', 'archived'];

    public function query(Request $request, string $ability = 'view'): Builder
    {
        $gate = $ability === 'view' ? config('security.dashboard.gate') : config('security.dashboard.incident_'.$ability.'_gate', match ($ability) {
            'manage' => 'manageSecurityIncidents', 'export' => 'exportSecurityIncidents', default => throw new \InvalidArgumentException('Unknown incident ability.'),
        });
        Gate::forUser($request->user())->authorize($gate);
        $tenant = app(TenantResolver::class)->resolve($request);
        if ($tenant !== null && ($tenant === '' || strlen($tenant) > 255 || preg_match('//u', $tenant) !== 1 || preg_match('/[\x00-\x1f\x7f]/', $tenant))) {
            throw new \RuntimeException('Trusted incident tenant unavailable.');
        }

        return IncidentDatabase::connection()->table('security_incidents')->where('application_scope', IncidentScope::application())->where('tenant', $tenant);
    }

    public function update(Request $request, string $id): void
    {
        $query = $this->query($request, 'manage')->where('id', $id);
        abort_unless((clone $query)->exists(), 404);
        $data = $this->reviewData($request->only(['revision', 'status', 'resolution', 'assignee']));
        $status = $data['status'] === 'reviewed' ? 'under_review' : $data['status'];
        $actor = $request->user()?->getAuthIdentifier();
        abort_unless(is_string($actor) || is_int($actor), 403);
        $redactor = app(Redactor::class);
        $actor = $redactor->fingerprint((string) $actor);
        if (array_key_exists('assignee', $data)) {
            // The host checks that the target belongs to the trusted tenant/application.
            Gate::forUser($request->user())->authorize(config('security.dashboard.incident_assign_gate', 'assignSecurityIncidents'), [$data['assignee']]);
        }
        $db = IncidentDatabase::connection(true);
        $db->transaction(function () use ($db, $query, $data, $status, $actor, $id, $redactor) {
            $before = (clone $query)->lockForUpdate()->first();
            abort_unless($before !== null, 404);
            abort_unless((int) $before->revision === (int) $data['revision'], 409, 'Incident revision changed.');
            $old = match ($before->status) {
                'open' => 'new', 'reviewed' => 'under_review', default => $before->status
            };
            $transitions = [
                'new' => ['under_review', 'confirmed', 'false_positive', 'resolved'],
                'under_review' => ['confirmed', 'false_positive', 'resolved'],
                'confirmed' => ['under_review', 'resolved'],
                'false_positive' => ['under_review', 'resolved', 'archived'],
                'resolved' => ['under_review', 'archived'],
                'archived' => ['under_review'],
            ];
            abort_unless($old === $status || in_array($status, $transitions[$old] ?? [], true), 422, 'Invalid incident transition.');
            $revision = (int) $before->revision + 1;
            $changes = ['status' => $status, 'revision' => $revision, 'resolution' => $redactor->text($data['resolution'], 2000)];
            if (array_key_exists('assignee', $data)) {
                $changes['assignee'] = $data['assignee'];
            }
            abort_unless((clone $query)->where('revision', $before->revision)->update($changes) === 1, 409);
            $details = ['before' => $old, 'after' => $status, 'resolution' => $changes['resolution'], 'assignee' => $changes['assignee'] ?? $before->assignee];
            $history = $redactor->clean(array_diff_key($details, ['resolution' => true]));
            $history['resolution'] = $changes['resolution'];
            $db->table('security_incident_history')->insert(['incident_id' => $id, 'application_scope' => $before->application_scope, 'revision' => $revision, 'actor' => $actor, 'status' => $status, 'details' => json_encode($history, JSON_THROW_ON_ERROR), 'format_version' => 2, 'created_at' => $db->raw('CURRENT_TIMESTAMP')]);
            $db->table('security_audit_logs')->insert(['actor' => $actor, 'action' => 'incident.update', 'details' => json_encode(['scope' => $before->application_scope, 'id' => $id, 'revision' => $revision, 'before' => $old, 'after' => $status], JSON_THROW_ON_ERROR), 'created_at' => $db->raw('CURRENT_TIMESTAMP')]);
        });
    }

    private function reviewData(#[\SensitiveParameter] array $input): array
    {
        $resolution = $input['resolution'] ?? null;
        abort_unless(is_string($resolution) && strlen($resolution) <= 8000 && mb_strlen($resolution) <= 2000, 422, 'Invalid incident review.');
        foreach (['revision', 'status', 'assignee'] as $field) {
            abort_if(isset($input[$field]) && ! is_string($input[$field]) && ! ($field === 'revision' && is_int($input[$field])), 422, 'Invalid incident review.');
        }
        $safe = app(Redactor::class)->clean(array_intersect_key($input, array_flip(['revision', 'status', 'assignee'])));
        $safe['resolution'] = app(Redactor::class)->text($resolution, 8192);
        $validator = Validator::make($safe, ['revision' => 'required|integer|min:0', 'status' => 'required|in:reviewed,'.implode(',', self::STATUSES), 'resolution' => 'required|string|max:8192', 'assignee' => ['sometimes', 'nullable', 'string', 'max:128', 'regex:/^[A-Za-z0-9_.:@-]+$/D']]);
        abort_if($validator->fails(), 422, 'Invalid incident review.');

        return $validator->validated();
    }
}
