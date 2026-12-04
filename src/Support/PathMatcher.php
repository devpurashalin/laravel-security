<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Support;

final class PathMatcher
{
    public static function matches(string $pattern, string $path): bool
    {
        return ! str_contains($path, "\0") && fnmatch($pattern, $path);
    }
}
