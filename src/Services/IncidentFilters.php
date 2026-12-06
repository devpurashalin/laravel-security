<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\Validator;
use Symfony\Component\HttpKernel\Exception\UnprocessableEntityHttpException;

/** Portable SQL uses indexed finding metadata, never arbitrary SQL or raw evidence. */
final class IncidentFilters
{
    public static function validate(#[\SensitiveParameter] array $input): array
    {
        $input = app(Redactor::class)->clean(array_intersect_key($input, array_flip(['status', 'score', 'category', 'severity', 'from', 'until', 'search', 'sort', 'direction'])));
        $validator = Validator::make($input, [
            'status' => 'nullable|in:open,reviewed,'.implode(',', IncidentManager::STATUSES),
            'score' => 'nullable|integer|min:0|max:100',
            'category' => ['nullable', 'string', 'regex:/^[a-zA-Z0-9_.:-]{1,64}$/D'],
            'severity' => 'nullable|in:low,medium,high,critical',
            'from' => 'nullable|date_format:Y-m-d', 'until' => 'nullable|date_format:Y-m-d'.(! empty($input['from']) ? '|after_or_equal:from' : ''),
            'search' => ['nullable', 'string', 'regex:/^[a-zA-Z0-9_.:-]{1,128}$/D'],
            'sort' => 'nullable|in:first_seen,last_seen,score,occurrences',
            'direction' => 'nullable|in:asc,desc',
        ]);
        if ($validator->fails()) {
            throw new UnprocessableEntityHttpException('Invalid incident filters.');
        }

        return $validator->validated();
    }

    public static function apply(Builder $query, #[\SensitiveParameter] array $filters): Builder
    {
        $filters = self::validate($filters);
        if (! empty($filters['status'])) {
            $statuses = match ($filters['status']) {
                'new' => ['new', 'open'], 'under_review' => ['under_review', 'reviewed'], default => [$filters['status']],
            };
            $query->whereIn('status', $statuses);
        }
        if (isset($filters['score'])) {
            $query->where('score', '>=', (int) $filters['score']);
        }
        if (! empty($filters['from'])) {
            $query->where('last_seen', '>=', $filters['from'].' 00:00:00');
        }
        if (! empty($filters['until'])) {
            $query->where('first_seen', '<', (new \DateTimeImmutable($filters['until'], new \DateTimeZone('UTC')))->modify('+1 day')->format('Y-m-d').' 00:00:00');
        }
        if (! empty($filters['category']) || ! empty($filters['severity'])) {
            $query->whereExists(function (Builder $findings) use ($filters) {
                $findings->selectRaw('1')->from('security_incident_findings')->whereColumn('incident_id', 'security_incidents.id');
                foreach (['category', 'severity'] as $field) {
                    if (! empty($filters[$field])) {
                        $findings->where($field, $filters[$field]);
                    }
                }
            });
        }
        if (! empty($filters['search'])) {
            $term = $filters['search'];
            $query->where(function (Builder $matches) use ($term) {
                $matches->where('id', $term)->orWhereExists(function (Builder $findings) use ($term) {
                    $findings->selectRaw('1')->from('security_incident_findings')->whereColumn('incident_id', 'security_incidents.id')->where('rule_id', $term);
                })->orWhereExists(function (Builder $occurrences) use ($term) {
                    $occurrences->selectRaw('1')->from('security_incident_occurrences')->whereColumn('incident_id', 'security_incidents.id')->where('correlation', $term);
                });
            });
        }
        $sort = $filters['sort'] ?? 'last_seen';
        $direction = $filters['direction'] ?? 'desc';

        return $query->orderBy($sort, $direction)->orderBy('id', $direction);
    }
}
