<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Files;

final class FilenamePolicy
{
    public function safe(#[\SensitiveParameter] string $name, bool $archive = false): bool
    {
        if ($name === '' || strlen($name) > ($archive ? 512 : 255) || preg_match('//u', $name) !== 1 || preg_match('/[\x00-\x1f\x7f:\\\\]|\p{Cf}/u', $name) || str_starts_with($name, '/') || (! $archive && str_contains($name, '/'))) {
            return false;
        }
        $parts = explode('/', rtrim($name, '/'));
        foreach ($parts as $part) {
            if ($part === '' || $part === '.' || $part === '..' || str_ends_with($part, '.') || str_ends_with($part, ' ') || preg_match('/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i', $part) || (str_starts_with($part, '.') && ! ($archive && $part === '.rels'))) {
                return false;
            }
        }

        return ! preg_match('/\.(?:php[0-9]?|phtml|phar|exe|dll|com|bat|cmd|sh|ps1|cgi|pl|py|js|html?|svg)(?:\.|$)/i', $name);
    }
}
