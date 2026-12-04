<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Events\IncidentRecorded;
use DevpuraShalin\Security\Notifications\SecurityAlert;
use DevpuraShalin\Security\Notifications\WebhookAlert;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Notification;

final class NotifyIncident
{
    public function handle(IncidentRecorded $event): void
    {
        if (! config('security.notifications.enabled') || $event->incident['score'] < config('security.notifications.minimum_score')) {
            return;
        }
        try {
            $state = app(State::class);
            $key = $state->key('notification:'.($event->incident['tenant'] ?? '').':'.implode(',', array_column($event->incident['rules'], 'rule')));
            if (! $state->cache()->add($key, true, config('security.notifications.cooldown'))) {
                return;
            }
            foreach (config('security.notifications.mail', []) as $mail) {
                Notification::route('mail', $mail)->notify(new SecurityAlert($event->incident));
            }
            foreach (config('security.notifications.webhooks', []) as $target) {
                Notification::route('securityWebhook', $target)->notify(new WebhookAlert($event->incident));
            }
        } catch (\Throwable $e) {
            Log::error('Security Shield notification failed', ['exception' => $e::class]);
        }
    }
}
