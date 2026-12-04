<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Facades;

use DevpuraShalin\Security\Engine\Registry;
use Illuminate\Support\Facades\Facade;

/** @method static void register(\DevpuraShalin\Security\Contracts\Detector $detector) */
final class SecurityShield extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return Registry::class;
    }
}
