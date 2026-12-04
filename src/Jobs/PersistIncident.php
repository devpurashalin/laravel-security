<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Jobs;

use DevpuraShalin\Security\Contracts\IncidentStore;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;

final class PersistIncident implements ShouldQueue
{
    use Queueable;

    public int $tries = 3;

    public function __construct(public array $incident) {}

    public function backoff(): array
    {
        return [5, 30, 120];
    }

    public function handle(IncidentStore $store): void
    {
        $store->record($this->incident);
    }
}
