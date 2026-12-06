<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use Illuminate\Console\Scheduling\Schedule;

final class IncidentSchedule
{
    public function register(Schedule $schedule): void
    {
        $enabled = config('security.incidents.exports.schedule_prune', false);
        if (! is_bool($enabled)) {
            throw new \InvalidArgumentException('Private export schedules require an explicit boolean.');
        }
        if ($enabled && config('security.incidents.exports.enabled') === true) {
            $schedule->command('security:incident-exports-prune --force --limit=25 --json')->name('security-incident-exports-prune')->hourly()->withoutOverlapping(10);
        }
    }
}
