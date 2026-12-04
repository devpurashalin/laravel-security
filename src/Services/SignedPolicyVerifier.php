<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use Illuminate\Support\Facades\DB;

final class SignedPolicyVerifier
{
    public function accept(string $payload, string $signature, string $publicKey): array
    {
        if (strlen($payload) > 65536 || ! extension_loaded('sodium')) {
            throw new \RuntimeException('Policy exceeds limits or sodium unavailable.');
        }
        $sig = base64_decode($signature, true);
        $key = base64_decode($publicKey, true);
        if ($sig === false || $key === false || strlen($key) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES || strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES || ! sodium_crypto_sign_verify_detached($sig, $payload, $key)) {
            throw new \RuntimeException('Invalid policy signature.');
        }
        $policy = json_decode($payload, true, 8, JSON_THROW_ON_ERROR);
        if (! is_array($policy) || ($policy['application'] ?? null) !== config('security.application') || ! is_int($policy['version'] ?? null) || ! is_int($policy['expires'] ?? null) || $policy['expires'] <= time()) {
            throw new \RuntimeException('Invalid or expired policy.');
        }
        // Only non-executable rule disabling is accepted as data for administrator review.
        if (array_diff(array_keys($policy), ['application', 'version', 'expires', 'disabled_rules']) || ! is_array($policy['disabled_rules'] ?? null) || count($policy['disabled_rules']) > 100) {
            throw new \RuntimeException('Unsupported policy fields.');
        }
        foreach ($policy['disabled_rules'] as $rule) {
            if (! is_string($rule) || ! preg_match('/^[a-z0-9_.-]{1,100}$/D', $rule)) {
                throw new \RuntimeException('Invalid policy rule.');
            }
        }
        $application = $policy['application'];
        DB::table('security_policy_versions')->insertOrIgnore(['application' => $application, 'version' => 0]);
        $updated = DB::table('security_policy_versions')->where('application', $application)->where('version', '<', $policy['version'])->update(['version' => $policy['version']]);
        if ($updated !== 1) {
            throw new \RuntimeException('Policy rollback or replay rejected.');
        }

        return $policy;
    }
}
