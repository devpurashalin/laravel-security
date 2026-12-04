<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Engine;

use DevpuraShalin\Security\Contracts\Detector;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use Illuminate\Support\Facades\Log;

final class Registry
{
    private array $detectors = [];

    private array $required = [];

    public function register(Detector $detector, bool $required = false): void
    {
        $this->detectors[$detector::class] = $detector;
        $this->required[$detector::class] = ($this->required[$detector::class] ?? false) || $required;
    }

    public function inspect(RequestContext $context): array
    {
        $findings = [];
        foreach ($this->detectors as $detector) {
            try {
                foreach ($detector->inspect($context) as $finding) {
                    if (! in_array($finding->rule, config('security.disabled_rules', []))) {
                        $findings[] = $finding;
                    }
                }
            } catch (\Throwable $error) {
                Log::error('Security Shield detector failed', ['detector' => $detector::class, 'exception' => $error::class]);
                if ($this->required[$detector::class] || config('security.failure') === 'closed') {
                    throw new ControlUnavailable('detector', $error);
                }
                // Optional detector failures never discard earlier findings or skip later controls.
            }
        }

        return (new FindingSet)->strongest($findings);
    }
}
