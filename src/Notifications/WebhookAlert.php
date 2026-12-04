<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Notifications;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Notifications\Notification;

final class WebhookAlert extends Notification implements ShouldQueue
{
    use Queueable;

    public int $tries = 3;

    public function __construct(public array $incident)
    {
        $this->onQueue(config('security.incidents.queue_name'));
    }

    public function via(object $notifiable): array
    {
        return [WebhookChannel::class];
    }

    public function backoff(): array
    {
        return [10, 60, 300];
    }
}
