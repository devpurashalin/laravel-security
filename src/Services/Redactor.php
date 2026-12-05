<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

final class Redactor
{
    public function clean(#[\SensitiveParameter] mixed $value, int $depth = 0): mixed
    {
        if ($depth > 8) {
            return '[depth limit]';
        }
        if (is_array($value)) {
            $out = [];
            foreach (array_slice($value, 0, 100, true) as $key => $item) {
                $sensitive = false;
                foreach (config('security.privacy.redact', []) as $word) {
                    if (str_contains(strtolower((string) $key), $word)) {
                        $sensitive = true;
                        break;
                    }
                }
                $out[substr((string) $key, 0, 100)] = $sensitive ? '[redacted]' : $this->clean($item, $depth + 1);
            }

            return $out;
        }
        if (is_string($value)) {
            return preg_replace('/[\x00-\x1f\x7f]/', '', substr($value, 0, 512));
        }

        return is_scalar($value) || $value === null ? $value : '[object]';
    }

    public function fingerprint(#[\SensitiveParameter] string $value): string
    {
        $key = (string) config('security.privacy.key');
        if ($key === '') {
            throw new \RuntimeException('A privacy HMAC key must be configured.');
        }

        return hash_hmac('sha256', $value, $key);
    }
}
