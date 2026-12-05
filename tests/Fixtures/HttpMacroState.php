<?php

namespace DevpuraShalin\Security\Tests\Fixtures;

use Illuminate\Http\Client\Factory;

final class HttpMacroState extends Factory
{
    public static function snapshot(): array
    {
        return self::$macros;
    }

    public static function restore(array $macros): void
    {
        self::$macros = $macros;
    }
}
