<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Detectors;

use DevpuraShalin\Security\Contracts\Detector;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\RequestContext;

final class SensitiveResourceDetector implements Detector
{
    public function inspect(RequestContext $context): iterable
    {
        $path = strtolower($context->path);
        // Exceptions only apply to canonical paths, never encoded traversal.
        if (! $context->ambiguous && ! str_contains($path, '..')) {
            foreach (config('security.protected.exceptions', []) as $exception) {
                if (fnmatch($exception, $path)) {
                    return;
                }
            }
        }
        $segments = explode('/', $path);
        $hit = $context->ambiguous;
        foreach ($segments as $part) {
            if ($part === '..' || str_starts_with($part, '.') || in_array($part, ['app', 'config', 'database', 'vendor', 'storage', 'bootstrap', 'tests', 'node_modules', '.git', '.svn'])) {
                $hit = true;
            }
            if (in_array($part, ['composer.json', 'composer.lock', 'artisan', 'phpunit.xml', 'dockerfile', 'docker-compose.yml', 'web.config', 'id_rsa', 'credentials'])) {
                $hit = true;
            }
            if (in_array(pathinfo($part, PATHINFO_EXTENSION), config('security.protected.extensions', []))) {
                $hit = true;
            }
        }
        foreach (config('security.protected.paths', []) as $pattern) {
            if (fnmatch(strtolower($pattern), $path)) {
                $hit = true;
            }
        }
        if ($hit) {
            yield new Finding('resource.sensitive', 'sensitive_resource', 100, 1, 'path', true);
        }
    }
}
