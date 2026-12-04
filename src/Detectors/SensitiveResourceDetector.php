<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Detectors;

use DevpuraShalin\Security\Contracts\Detector;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Support\PathMatcher;

final class SensitiveResourceDetector implements Detector
{
    public function inspect(RequestContext $context): iterable
    {
        $path = strtolower($context->path);
        if ($context->ambiguous) {
            yield new Finding('resource.sensitive', 'sensitive_resource', 100, 1, 'path', true);

            return;
        }
        // Exceptions only apply to canonical paths, never encoded traversal.
        if (! str_contains($path, '..')) {
            foreach (config('security.protected.exceptions', []) as $exception) {
                if (PathMatcher::matches($exception, $path)) {
                    return;
                }
            }
        }
        $segments = explode('/', $path);
        $hit = false;
        foreach ($segments as $index => $part) {
            if ($part === '..' || str_starts_with($part, '.') || in_array($part, config('security.protected.directories', ['app', 'config', 'database', 'vendor', 'storage', 'bootstrap', 'tests', 'node_modules', '.git', '.svn']), true)) {
                $hit = true;
            }
            if (in_array($part, config('security.protected.filenames', ['composer.json', 'composer.lock', 'artisan', 'phpunit.xml', 'dockerfile', 'docker-compose.yml', 'web.config', 'id_rsa', 'credentials']), true)) {
                $hit = true;
            }
            if (! (($index === 1) && $part === 'index.php') && in_array(pathinfo($part, PATHINFO_EXTENSION), config('security.protected.extensions', []))) {
                $hit = true;
            }
        }
        foreach (array_merge(config('security.protected.paths', []), config('security.protected.debug_paths', []), config('security.protected.archive_patterns', [])) as $pattern) {
            if (PathMatcher::matches(strtolower($pattern), $path)) {
                $hit = true;
            }
        }
        if ($hit) {
            yield new Finding('resource.sensitive', 'sensitive_resource', 100, 1, 'path', true);
        }
    }
}
