<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

use DevpuraShalin\Security\Data\Decision;

interface DecisionPolicy
{
    public function decide(array $findings, string $mode): Decision;
}
