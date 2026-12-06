<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Jobs;

use DevpuraShalin\Security\Contracts\IncidentExportStore;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;

final class BuildIncidentExport implements ShouldQueue
{
    use Queueable;

    public int $tries = 3;

    public int $timeout = 90;

    public function __construct(public string $id) {}

    public function backoff(): array
    {
        return [10, 30, 120];
    }

    public function handle(IncidentExportStore $store): void
    {
        $store->process($this->id);
    }
}
