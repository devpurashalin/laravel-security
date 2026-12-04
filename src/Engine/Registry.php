<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Engine;

use DevpuraShalin\Security\Contracts\Detector;
use DevpuraShalin\Security\Data\RequestContext;

final class Registry
{
    private array $detectors = [];

    public function register(Detector $detector): void
    {
        $this->detectors[$detector::class] = $detector;
    }

    public function inspect(RequestContext $context): array
    {
        $findings = [];
        foreach ($this->detectors as $detector) {
            foreach ($detector->inspect($context) as $finding) {
                if (! in_array($finding->rule, config('security.disabled_rules', []))) {
                    $findings[$finding->rule.'|'.$finding->component] = $finding;
                }
            }
        }

        return array_values($findings);
    }
}
