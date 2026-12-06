<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

/** Pure configuration validation, also used by the deployment auditor. */
final class ResponsePolicy
{
    public static function load(): array
    {
        $raw = config('security.response');
        if (! is_array($raw)) {
            throw new \InvalidArgumentException('Invalid response policy.');
        }
        $headers = $raw['headers'] ?? [];
        if (! is_array($headers) || count($headers) > 32) {
            throw new \InvalidArgumentException('Invalid response header budget.');
        }
        $bytes = 0;
        foreach ($headers as $name => $value) {
            if (! is_string($name) || ! self::headerName($name) || ! is_string($value) || strlen($value) > 4096 || preg_match('/[\x00-\x1f\x7f]/', $value)) {
                throw new \InvalidArgumentException('Invalid response header.');
            }
            $bytes += strlen($name) + strlen($value);
        }
        if ($bytes > 16384) {
            throw new \InvalidArgumentException('Response headers exceed their budget.');
        }
        $remove = self::strings($raw['remove_headers'] ?? [], 32, 64);
        foreach ($remove as $name) {
            if (! self::headerName($name)) {
                throw new \InvalidArgumentException('Invalid response header removal.');
            }
        }
        $csp = $raw['csp'] ?? [];
        $hsts = $raw['hsts'] ?? [];
        $cache = $raw['sensitive_cache'] ?? [];
        if (! is_array($csp) || ! is_array($hsts) || ! is_array($cache)) {
            throw new \InvalidArgumentException('Invalid structured response policy.');
        }
        $directives = $csp['directives'] ?? ['default-src' => ["'self'"], 'base-uri' => ["'self'"], 'frame-ancestors' => ["'self'"]];
        if (! is_array($directives) || $directives === [] || count($directives) > 32) {
            throw new \InvalidArgumentException('Invalid CSP directive budget.');
        }
        $cspBytes = 0;
        foreach ($directives as $name => $values) {
            if (! is_string($name) || ! preg_match('/^[a-z][a-z0-9-]{0,63}$/D', $name)) {
                throw new \InvalidArgumentException('Invalid CSP directive.');
            }
            foreach (self::strings($values, 32, 256) as $value) {
                if (str_contains($value, ';') || (str_contains($value, '{nonce}') && $value !== "'nonce-{nonce}'")) {
                    throw new \InvalidArgumentException('Invalid CSP expression.');
                }
                $cspBytes += strlen($value) + 1;
            }
            $cspBytes += strlen($name) + 2;
        }
        if ($cspBytes > 4096) {
            throw new \InvalidArgumentException('CSP exceeds its header budget.');
        }
        $source = $csp['nonce_source'] ?? 'request';
        $attribute = $csp['nonce_attribute'] ?? '_security_csp_nonce';
        if (! in_array($source, ['request', 'vite'], true) || ! is_string($attribute) || ! preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,63}$/D', $attribute)) {
            throw new \InvalidArgumentException('Invalid trusted nonce source.');
        }
        $age = self::integer($hsts['max_age'] ?? 31536000, 0, 63072000);
        $subdomains = self::boolean($hsts['include_subdomains'] ?? false);
        $preload = self::boolean($hsts['preload'] ?? false);
        if ($preload && (! $subdomains || $age < 31536000)) {
            throw new \InvalidArgumentException('Preload requires subdomains and at least one year.');
        }

        return ['headers' => $headers, 'remove' => $remove,
            'overwrite' => self::boolean($raw['overwrite'] ?? false),
            'inspect' => self::boolean($raw['inspect'] ?? false), 'audit' => self::boolean($raw['audit'] ?? false),
            'max_bytes' => self::integer($raw['max_bytes'] ?? 32768, 1, 262144),
            'except' => self::strings($raw['inspect_except'] ?? [], 32, 512),
            'csp' => ['enabled' => self::boolean($csp['enabled'] ?? false), 'report_only' => self::boolean($csp['report_only'] ?? true), 'directives' => $directives],
            'hsts' => ['enabled' => self::boolean($hsts['enabled'] ?? false), 'max_age' => $age, 'subdomains' => $subdomains, 'preload' => $preload],
            'cache' => ['enabled' => self::boolean($cache['enabled'] ?? false), 'overwrite' => self::boolean($cache['overwrite'] ?? false), 'paths' => self::strings($cache['paths'] ?? [], 32, 512)]];
    }

    private static function headerName(string $name): bool
    {
        return preg_match('/^[A-Za-z0-9!#$%&\x27*+.^_\x60|~-]{1,64}$/D', $name) === 1;
    }

    private static function strings(mixed $values, int $count, int $length): array
    {
        if (! is_array($values) || ! array_is_list($values) || count($values) > $count) {
            throw new \InvalidArgumentException('Invalid response policy list.');
        }
        foreach ($values as $value) {
            if (! is_string($value) || $value === '' || strlen($value) > $length || preg_match('/[\x00-\x1f\x7f]/', $value)) {
                throw new \InvalidArgumentException('Invalid response policy value.');
            }
        }

        return $values;
    }

    private static function boolean(mixed $value): bool
    {
        if (! is_bool($value)) {
            throw new \InvalidArgumentException('Invalid response policy flag.');
        }

        return $value;
    }

    private static function integer(mixed $value, int $minimum, int $maximum): int
    {
        if (! is_int($value) || $value < $minimum || $value > $maximum) {
            throw new \InvalidArgumentException('Invalid response policy limit.');
        }

        return $value;
    }
}
