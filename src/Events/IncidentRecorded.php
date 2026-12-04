<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Events;

final readonly class IncidentRecorded
{
    public function __construct(public array $incident) {}
}
