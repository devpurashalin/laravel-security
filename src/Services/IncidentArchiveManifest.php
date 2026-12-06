<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

final class IncidentArchiveManifest
{
    public static function validate(array $input, ?string $tenant, bool $historical = false): array
    {
        $scope = IncidentScope::application();
        $tenantKey = app(Redactor::class)->fingerprint(json_encode([$tenant], JSON_THROW_ON_ERROR));
        if (($input['protocol'] ?? null) !== 1 || ($input['scope'] ?? null) !== $scope || ! is_string($input['tenant_key'] ?? null) || ! preg_match('/^[a-f0-9]{64}$/D', $input['tenant_key']) || (! $historical && $input['tenant_key'] !== $tenantKey) || ! is_string($input['batch_id'] ?? null) || ! preg_match('/^[a-f0-9]{32}$/D', $input['batch_id']) || ! is_array($input['records'] ?? null) || ! array_is_list($input['records']) || $input['records'] === [] || count($input['records']) > 100) {
            throw new \InvalidArgumentException('Invalid private archive manifest.');
        }
        $records = [];
        $ids = [];
        $occurrences = 0;
        $history = 0;
        foreach ($input['records'] as $record) {
            if (! is_array($record) || ! is_string($record['id'] ?? null) || ! preg_match('/^[A-Za-z0-9_-]{1,64}$/D', $record['id']) || isset($ids[$record['id']]) || ! is_string($record['fingerprint'] ?? null) || ! preg_match('/^[a-f0-9]{64}$/D', $record['fingerprint'])) {
                throw new \InvalidArgumentException('Invalid archived record proof.');
            }
            $ids[$record['id']] = true;
            foreach (['occurrence_rows', 'history_rows'] as $field) {
                if (! is_int($record[$field] ?? null) || $record[$field] < 0 || $record[$field] > 10000) {
                    throw new \InvalidArgumentException('Invalid archived history count.');
                }
            }
            $occurrences += $record['occurrence_rows'];
            $history += $record['history_rows'];
            $records[] = ['id' => $record['id'], 'fingerprint' => $record['fingerprint'], 'occurrence_rows' => $record['occurrence_rows'], 'history_rows' => $record['history_rows']];
        }
        if ($occurrences > 10000 || $history > 10000) {
            throw new \InvalidArgumentException('Archive history budget exceeded.');
        }

        return ['protocol' => 1, 'scope' => $scope, 'tenant_key' => $historical ? $input['tenant_key'] : $tenantKey, 'batch_id' => $input['batch_id'], 'records' => $records];
    }

    public static function integer(#[\SensitiveParameter] mixed $value): int
    {
        $count = is_int($value) ? $value : (is_string($value) ? filter_var($value, FILTER_VALIDATE_INT) : false);
        if ($count === false || $count < 0) {
            throw new \RuntimeException('Invalid persisted incident counter.');
        }

        return $count;
    }

    public static function fingerprint(#[\SensitiveParameter] object $row): string
    {
        try {
            $value = json_encode([$row->id, $row->application_scope, $row->tenant, $row->score, $row->action, $row->payload, self::integer($row->occurrences), $row->status, $row->resolution, $row->first_seen, $row->last_seen, $row->recorded_at, (bool) $row->event_times_verified, self::integer($row->revision), $row->assignee], JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new \RuntimeException('Invalid incident state for archival.');
        }

        return app(Redactor::class)->fingerprint($value);
    }
}
