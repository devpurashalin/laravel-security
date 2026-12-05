<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use Illuminate\Console\Scheduling\Event;
use Illuminate\Console\Scheduling\Schedule;

final class QuarantineSchedule
{
    public function register(Schedule $schedule): void
    {
        if (config('security.quarantine.enabled', false) !== true) {
            return;
        }
        foreach (['scan', 'prune'] as $operation) {
            $enabled = config('security.quarantine.schedule.'.$operation, false);
            if (! is_bool($enabled)) {
                throw new \InvalidArgumentException('Quarantine schedules require explicit boolean configuration.');
            }
            if (! $enabled) {
                continue;
            }
            $frequency = config('security.quarantine.schedule.'.$operation.'_frequency', $operation === 'scan' ? 'everyFiveMinutes' : 'daily');
            if (! in_array($frequency, ['everyMinute', 'everyFiveMinutes', 'hourly', 'daily'], true)) {
                throw new \InvalidArgumentException('Unsupported bounded quarantine schedule frequency.');
            }
            $event = $schedule->command('security:quarantine-'.($operation === 'scan' ? 'inspect' : 'prune').' --all-tenants --force --json --limit=25')->name('security-quarantine-'.$operation)->withoutOverlapping(10);
            $this->frequency($event, $frequency);
        }
    }

    private function frequency(Event $event, string $frequency): void
    {
        match ($frequency) {
            'everyMinute' => $event->everyMinute(),
            'everyFiveMinutes' => $event->everyFiveMinutes(),
            'hourly' => $event->hourly(),
            'daily' => $event->daily(),
            default => throw new \InvalidArgumentException('Invalid quarantine schedule frequency.'),
        };
    }
}
