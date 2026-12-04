<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

interface IncidentStore
{
    public function record(array $incident): void;
}
