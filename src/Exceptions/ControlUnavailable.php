<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Exceptions;

final class ControlUnavailable extends \RuntimeException
{
    public function __construct(public readonly string $control, ?\Throwable $previous = null)
    {
        parent::__construct('Security control unavailable: '.$control, 0, $previous);
    }
}
