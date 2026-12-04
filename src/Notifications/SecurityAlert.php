<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Notifications;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;

final class SecurityAlert extends Notification implements ShouldQueue
{
    use Queueable;

    public int $tries = 3;

    public function __construct(public array $incident)
    {
        $this->onQueue(config('security.incidents.queue_name'));
    }

    public function via(object $notifiable): array
    {
        return ['mail'];
    }

    public function toMail(object $notifiable): MailMessage
    {
        return (new MailMessage)->subject('Security Shield incident')->line('Application: '.$this->incident['application'])->line('Score: '.$this->incident['score'])->line('Correlation: '.$this->incident['correlation']);
    }
}
