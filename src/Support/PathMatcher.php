<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Support;

final class PathMatcher
{
    public static function matches(string $pattern, string $path): bool
    {
        if (str_contains($path, "\0")) {
            return false;
        }
        $path = rtrim($path, '/') ?: '/';

        // Preserve fnmatch syntax (including escaped/class-matched slashes), while
        // treating URLs that Laravel routes identically as the same policy target.
        return fnmatch($pattern, $path) || ($path !== '/' && fnmatch($pattern, $path.'/'));
    }
}
