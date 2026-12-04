<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Notifications;

use DevpuraShalin\Security\Http\SafeHttpClient;

final class WebhookChannel
{
    public function __construct(private SafeHttpClient $http) {}

    public function send(object $notifiable, WebhookAlert $notification): void
    {
        $target = $notifiable->routeNotificationFor('securityWebhook');
        if (! is_array($target) || ! isset($target['url'])) {
            throw new \InvalidArgumentException('Webhook target is missing.');
        }
        $i = $notification->incident;
        $text = 'Security Shield: '.$i['application'].' score '.$i['score'].' correlation '.$i['correlation'];
        $body = match ($target['provider'] ?? 'generic') {
            'slack' => ['text' => $text], 'teams' => ['text' => $text], 'discord' => ['content' => $text],
            'telegram' => ['chat_id' => $target['chat_id'] ?? '', 'text' => $text],
            'generic' => ['application' => $i['application'], 'score' => $i['score'], 'correlation' => $i['correlation']],
            default => throw new \InvalidArgumentException('Unknown webhook provider.'),
        };
        $this->http->send('POST', $target['url'], $body, isset($target['token']) ? ['Authorization' => 'Bearer '.$target['token']] : []);
    }
}
