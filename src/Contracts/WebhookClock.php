<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

interface WebhookClock
{
    /** Current Unix time in seconds; synchronize application hosts with a trusted time source. */
    public function timestamp(): int;
}
