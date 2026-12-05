<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Api;

use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use Opis\JsonSchema\CompliantValidator;
use Opis\JsonSchema\Helper;

/** Configuration-owned schemas only. No filesystem/network loaders or executable extensions. */
final class LocalJsonSchema
{
    public function valid(mixed $data, array|bool $schema): bool
    {
        $patterns = [];
        $previous = ['pcre.backtrack_limit' => ini_get('pcre.backtrack_limit'), 'pcre.recursion_limit' => ini_get('pcre.recursion_limit')];
        try {
            foreach (['pcre.backtrack_limit' => 10000, 'pcre.recursion_limit' => 1000] as $key => $maximum) {
                if (ini_set($key, (string) min($maximum, (int) $previous[$key])) === false) {
                    throw new \RuntimeException('Cannot bound schema regular expressions.');
                }
            }
            $encoded = json_encode($schema, JSON_THROW_ON_ERROR);
            if (strlen($encoded) > 32768) {
                throw new \InvalidArgumentException('Schema exceeds budget.');
            }
            $schema = is_bool($schema) ? $schema : json_decode($encoded, false, 32, JSON_THROW_ON_ERROR);
            $remaining = 256;
            $this->check($schema, $schema, [], $remaining, $patterns);
            $this->patterns($data, $patterns);

            return (new CompliantValidator)->validate($data, $schema)->isValid();
        } catch (\Throwable $error) {
            throw new ControlUnavailable('json_schema', $error);
        } finally {
            foreach ($previous as $key => $value) {
                ini_set($key, $value);
            }
        }
    }

    private function check(mixed $value, mixed $root, array $references, int &$remaining, array &$patterns): void
    {
        if (--$remaining < 0) {
            throw new \InvalidArgumentException('Schema expansion exceeds budget.');
        }
        if (! is_object($value) && ! is_array($value)) {
            return;
        }
        foreach ($value as $key => $child) {
            if ($key === 'pattern' && is_string($child)) {
                $patterns[$child] = $child;
            }
            if ($key === 'patternProperties' && is_object($child)) {
                foreach (array_keys(get_object_vars($child)) as $pattern) {
                    $patterns[$pattern] = (string) $pattern;
                }
            }
            if (count($patterns) > 16) {
                throw new \InvalidArgumentException('Too many schema patterns.');
            }
            if (in_array($key, ['$id', '$dynamicRef', '$recursiveRef'], true)) {
                throw new \InvalidArgumentException('Only local, nonrecursive schemas are supported.');
            }
            if ($key === '$ref') {
                if (! is_string($child) || ! str_starts_with($child, '#/') || isset($references[$child])) {
                    throw new \InvalidArgumentException('Invalid or recursive schema reference.');
                }
                $target = $root;
                foreach (explode('/', substr($child, 2)) as $segment) {
                    $segment = str_replace(['~1', '~0'], ['/', '~'], rawurldecode($segment));
                    if (! is_object($target) || ! property_exists($target, $segment)) {
                        throw new \InvalidArgumentException('Missing schema reference.');
                    }
                    $target = $target->{$segment};
                }
                $this->check($target, $root, $references + [$child => true], $remaining, $patterns);
            } else {
                $this->check($child, $root, $references, $remaining, $patterns);
            }
        }
    }

    private function patterns(mixed $value, array $patterns): void
    {
        // Preflight every string/key so a PCRE resource failure cannot be hidden by
        // conditional/negated schema branches or interpreted as a nonmatching key.
        if (is_string($value)) {
            foreach ($patterns as $pattern) {
                if (strlen($pattern) > 256 || str_contains($pattern, "\x07") || preg_match(Helper::patternToRegex($pattern), $value) === false) {
                    throw new \RuntimeException('Schema pattern exceeds its resource budget.');
                }
            }
        } elseif (is_object($value) || is_array($value)) {
            foreach ($value as $key => $child) {
                $this->patterns((string) $key, $patterns);
                $this->patterns($child, $patterns);
            }
        }
    }
}
