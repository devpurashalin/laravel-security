<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use Illuminate\Support\Facades\Crypt;

/** Keep key-bearing provider exception messages and arguments out of diagnostics. */
final class ArtifactKeyWrapper
{
    public function wrap(#[\SensitiveParameter] string $key): string
    {
        if (strlen($key) !== 32) {
            throw new \InvalidArgumentException('Invalid private artifact key.');
        }
        try {
            return Crypt::encryptString(base64_encode($key));
        } catch (\Throwable) {
            throw new \RuntimeException('Private artifact key wrapping unavailable.');
        }
    }

    public function unwrap(#[\SensitiveParameter] string $wrapped): string
    {
        try {
            $key = base64_decode(Crypt::decryptString($wrapped), true);
        } catch (\Throwable) {
            throw new \RuntimeException('Private artifact key unwrapping unavailable.');
        }
        if (! is_string($key) || strlen($key) !== 32) {
            throw new \RuntimeException('Invalid private artifact key.');
        }

        return $key;
    }
}
