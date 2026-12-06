<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

final class IncidentRetentionPolicy
{
    public static function load(): array
    {
        $raw = config('security.incidents');
        if (! is_array($raw)) {
            throw new \InvalidArgumentException('Invalid incident storage configuration.');
        }
        $days = self::number($raw['retention_days'] ?? 30, 1, 3650);
        $grace = self::number($raw['legacy_grace_days'] ?? 1, 0, 7);
        $mode = $raw['retention_mode'] ?? 'delete';
        $schedule = $raw['schedule_prune'] ?? false;
        $archive = $raw['archive'] ?? [];
        $statuses = $raw['retention_statuses'] ?? array_merge(IncidentManager::STATUSES, ['open', 'reviewed']);
        if (! in_array($mode, ['delete', 'archive'], true) || ! is_bool($schedule) || ! is_array($archive) || ! is_array($statuses) || ! array_is_list($statuses) || $statuses === [] || count($statuses) > 8) {
            throw new \InvalidArgumentException('Invalid incident retention policy.');
        }
        foreach ($statuses as $status) {
            if (! in_array($status, array_merge(IncidentManager::STATUSES, ['open', 'reviewed']), true)) {
                throw new \InvalidArgumentException('Invalid retention status selector.');
            }
        }
        $enabled = $archive['enabled'] ?? false;
        $archiveSchedule = $archive['schedule_prune'] ?? false;
        $path = $archive['path'] ?? null;
        if (! is_bool($enabled) || ! is_bool($archiveSchedule) || ($mode === 'archive' && ! $enabled) || ($path !== null && (! is_string($path) || strlen($path) > 4096 || ! str_starts_with($path, '/') || preg_match('~(?:^|/)\.\.?(?:/|$)|[\x00-\x1f\x7f\\\\]~', $path)))) {
            throw new \InvalidArgumentException('Invalid private archive policy.');
        }
        $records = self::number($archive['max_records'] ?? 1024, 1, 4096);

        return ['days' => $days, 'legacy_grace_days' => $grace, 'mode' => $mode, 'schedule' => $schedule, 'statuses' => array_values(array_unique($statuses)), 'archive' => ['enabled' => $enabled, 'schedule' => $archiveSchedule, 'path' => $path, 'max_records' => $records, 'max_tenant_records' => self::number($archive['max_tenant_records'] ?? min(256, $records), 1, $records), 'max_bytes' => self::number($archive['max_bytes'] ?? 1073741824, 1048576, 8589934592), 'days' => self::number($archive['retention_days'] ?? 90, 1, 3650)]];
    }

    private static function number(mixed $value, int $minimum, int $maximum): int
    {
        if (! is_int($value) || $value < $minimum || $value > $maximum) {
            throw new \InvalidArgumentException('Invalid bounded retention setting.');
        }

        return $value;
    }
}
