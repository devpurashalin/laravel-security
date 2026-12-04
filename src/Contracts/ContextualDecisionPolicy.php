<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Contracts;

use DevpuraShalin\Security\Data\Decision;
use DevpuraShalin\Security\Data\RequestContext;

interface ContextualDecisionPolicy extends DecisionPolicy
{
    public function decideFor(RequestContext $context, array $findings, string $mode, array $settings): Decision;
}
