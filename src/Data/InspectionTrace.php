<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Data;

/** Request-local only. Removed from the request in the outer middleware's finally block. */
final class InspectionTrace
{
    public bool $enforced = false;

    public string $action = 'allow';

    public bool $threatCounted = false;

    public array $observations = [];

    public function __construct(public RequestContext $context, public array $findings, public string $mode, public array $settings) {}

    public function dispose(): void
    {
        // Debuggers may retain unwound stack frames; never leave request data in this DTO.
        unset($this->context);
        $this->findings = [];
        $this->observations = [];
        $this->settings = [];
    }
}
