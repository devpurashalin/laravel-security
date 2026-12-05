<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Webhooks;

use DevpuraShalin\Security\Contracts\WebhookClock;

final class SystemWebhookClock implements WebhookClock
{
    public function timestamp(): int
    {
        return time();
    }
}
