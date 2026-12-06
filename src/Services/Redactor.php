<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

final class Redactor
{
    public function clean(#[\SensitiveParameter] mixed $value, int $depth = 0): mixed
    {
        $words = $this->words();
        $nodes = 4096;
        $bytes = 65536;

        return $this->walk($value, max(0, $depth), $words, $nodes, $bytes);
    }

    /** Safe free-form annotations; protocol fields should continue to use clean(). */
    public function text(#[\SensitiveParameter] string $value, int $maximumBytes = 512): string
    {
        if ($maximumBytes < 1 || $maximumBytes > 8192) {
            throw new \InvalidArgumentException('Invalid annotation budget.');
        }
        $words = $this->words();

        return $this->string($value, $maximumBytes, $words);
    }

    private function words(): array
    {
        $configured = config('security.privacy.redact', []);
        if (! is_array($configured) || count($configured) > 128) {
            throw new \InvalidArgumentException('Invalid redaction policy.');
        }
        $words = ['password', 'passwd', 'pwd', 'otp', 'totp', 'token', 'secret', 'credential', 'authorization', 'cookie', 'session', 'privatekey', 'appkey', 'apikey', 'accesskey', 'credit', 'card', 'cvv', 'cvc'];
        foreach ($configured as $word) {
            if (! is_string($word) || $word === '' || strlen($word) > 64 || ! preg_match('/^[A-Za-z0-9_-]+$/D', $word)) {
                throw new \InvalidArgumentException('Invalid redaction field.');
            }
            $normalized = $this->field($word);
            if ($normalized === '') {
                throw new \InvalidArgumentException('Invalid redaction field.');
            }
            $words[] = $normalized;
        }

        return $words;
    }

    private function walk(#[\SensitiveParameter] mixed $value, int $depth, array $words, int &$nodes, int &$bytes): mixed
    {
        if ($nodes-- < 1) {
            return '[budget limit]';
        }
        if ($depth > 8) {
            return '[depth limit]';
        }
        if (is_array($value)) {
            $values = array_slice($value, 0, 100, true);
            $scalars = [];
            // Reserve simple envelope metadata before traversing optional graphs.
            foreach ($values as $key => $item) {
                if (! is_array($item)) {
                    $scalars[$key] = $this->sensitive((string) $key, $words) ? (--$nodes >= 0 ? '[redacted]' : '[budget limit]') : $this->walk($item, $depth + 1, $words, $nodes, $bytes);
                }
            }
            $out = [];
            foreach ($values as $key => $item) {
                $safe = strlen((string) $key) > 100 ? '[oversized-key-'.count($out).']' : $this->string((string) $key, 100, $words);
                $collision = 0;
                while (array_key_exists($safe, $out)) {
                    $safe = '[duplicate-key-'.count($out).'-'.$collision++.']';
                }
                if (is_array($item) && (strlen((string) $key) > 100 || $this->sensitive((string) $key, $words))) {
                    $nodes--;
                }
                $out[$safe] = strlen((string) $key) > 100 || $this->sensitive((string) $key, $words) ? '[redacted]' : (is_array($item) ? $this->walk($item, $depth + 1, $words, $nodes, $bytes) : $scalars[$key]);
            }

            return $out;
        }
        if (is_string($value)) {
            if ($bytes < 1) {
                return '[budget limit]';
            }
            $result = $this->string($value, min(512, $bytes), $words);
            $bytes -= strlen($result);

            return $result;
        }
        if (is_float($value) && ! is_finite($value)) {
            return '[non-finite]';
        }
        if (is_int($value) && $this->payment((string) $value)) {
            return '[redacted]';
        }

        return is_scalar($value) || $value === null ? $value : '[object]';
    }

    private function field(string $name): string
    {
        return preg_replace('/[^a-z0-9]/', '', strtolower(substr($name, 0, 256)));
    }

    private function sensitive(string $name, array $words): bool
    {
        $field = $this->field($name);
        if (in_array($field, ['body', 'requestbody', 'responsebody', 'rawbody', 'rawrequest', 'rawresponse'], true)) {
            return true;
        }
        foreach ($words as $word) {
            if (str_contains($field, $word)) {
                return true;
            }
        }

        return false;
    }

    private function string(#[\SensitiveParameter] string $value, int $limit, array $words): string
    {
        // Normalize bounded input before truncating so split UTF-8 cannot break
        // JSON persistence, and a long credential cannot leave a visible suffix.
        $value = substr($value, 0, 8192);
        if (preg_match('//u', $value) !== 1) {
            $value = json_decode(json_encode($value, JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR), true, 4, JSON_THROW_ON_ERROR);
        }
        if (preg_match('/[\x80-\xff]/', $value)) {
            $value = str_replace(["\u{2028}", "\u{2029}"], "\n", $value);
            $value = preg_replace('/\p{Cf}/u', '', $value);
        }
        $value = preg_replace('~-----BEGIN ((?:[A-Z0-9]+ )?PRIVATE KEY(?: BLOCK)?)-----[\s\S]*?(?:-----END \1-----|$)~', '[redacted private key]', $value);
        $value = preg_replace('~\b(?:authorization|proxy-authorization|set-cookie|cookie)[\x22\x27]?\s{0,16}[:=]\s{0,16}[^\r\n]*~i', '[redacted header]', $value);
        $value = preg_replace('~\b(?:Bearer|Basic)\s+[^\s<>\x22\x27,;]+~i', '[redacted credential]', $value);
        $value = preg_replace_callback('~\b([A-Za-z_][A-Za-z0-9_.-]{0,63})([\x22\x27]?\s{0,16}[:=]\s{0,16})(\x22(?:[^\x22\\\\]|\\\\.)*(?:\x22|$)|\x27(?:[^\x27\\\\]|\\\\.)*(?:\x27|$)|[^\s<>\x22\x27,;]+)~',
            function ($match) use ($words) {
                if (! $this->sensitive($match[1], $words)) {
                    return $match[0];
                }
                $quote = in_array($match[3][0], ['"', "'"], true) ? $match[3][0] : '';

                return $match[1].$match[2].$quote.'[redacted]'.$quote;
            }, $value);
        $value = preg_replace('~(?<![A-Za-z0-9_-])(?:eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|(?:AKIA|ASIA)[A-Z0-9]{16}|(?:gh[pousr]_|github_pat_|sk_live_|sk_test_|rk_live_)[A-Za-z0-9_]{16,})(?![A-Za-z0-9_-])~', '[redacted credential]', $value);
        $value = preg_replace_callback('~(?<![A-Za-z0-9])(?:[0-9][ -]?){13,19}(?![A-Za-z0-9])~', fn ($match) => $this->payment($match[0]) ? '[redacted payment]' : $match[0], $value);
        $value = preg_replace('/[\x00-\x1f\x7f]/', '', $value);
        $value = substr($value, 0, $limit);
        while ($value !== '' && preg_match('//u', $value) !== 1) {
            $value = substr($value, 0, -1);
        }

        return $value;
    }

    private function payment(string $value): bool
    {
        $digits = str_replace([' ', '-'], '', $value);
        if (! ctype_digit($digits) || strlen($digits) < 13 || strlen($digits) > 19) {
            return false;
        }
        $sum = 0;
        $double = false;
        for ($index = strlen($digits) - 1; $index >= 0; $index--) {
            $digit = (int) $digits[$index];
            if ($double) {
                $digit *= 2;
                $digit = $digit > 9 ? $digit - 9 : $digit;
            }
            $sum += $digit;
            $double = ! $double;
        }

        return $sum % 10 === 0;
    }

    public function fingerprint(#[\SensitiveParameter] string $value): string
    {
        $key = config('security.privacy.key');
        if (! is_string($key) || $key === '' || strlen($key) > 4096) {
            throw new \RuntimeException('A privacy HMAC key must be configured.');
        }

        return hash_hmac('sha256', $value, $key);
    }
}
