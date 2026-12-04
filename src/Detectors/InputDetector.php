<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Detectors;

use DevpuraShalin\Security\Contracts\Detector;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Support\SqlIndicators;

final class InputDetector implements Detector
{
    private const PATTERNS = [
        'sql' => '/\bunion\s+(?:all\s+)?select\b|\b(?:or|and)\s+[\'"]?1[\'"]?\s*=\s*[\'"]?1|\b(?:sleep|benchmark)\s*\(/i',
        'xss' => '/<\s*script\b|javascript\s*:|\bon(?:error|load)\s*=/i',
        'command' => '/[;|&]\s*(?:cat|curl|wget|bash|sh|powershell)\b|\$\(|`[^`]{1,256}`/i',
        'traversal' => '~(?:\.\.[/\\\\])~',
        'inclusion' => '~(?:php|data|expect|file)://|(?:/etc/passwd|/proc/self/)~i',
        'template' => '/\{\{\s*[0-9]+\s*[*+]\s*[0-9]+\s*\}\}|\$\{(?:jndi:|[0-9]+\s*[*+])/i',
        'deserialization' => '/O:[0-9]{1,5}:"[^"\r\n]{1,100}":[0-9]{1,5}:\{/i',
    ];

    public function inspect(RequestContext $context): iterable
    {
        $text = $context->path.' '.urldecode($context->sample);
        foreach (self::PATTERNS as $name => $pattern) {
            if (preg_match($pattern, $text) === 1 || $name === 'sql' && (new SqlIndicators)->suspicious($text)) {
                yield new Finding('input.'.$name, $name, 60, .85, 'input');
            }
        }
    }
}
