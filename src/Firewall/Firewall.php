<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Firewall;

use DevpuraShalin\Security\Contracts\FirewallStore;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Services\State;
use Illuminate\Support\Facades\Crypt;
use Symfony\Component\HttpFoundation\IpUtils;

final class Firewall
{
    public function __construct(private State $state) {}

    public function trusted(string $ip, ?string $tenant = null): bool
    {
        $ip = $this->normalize('ip', $ip, $tenant);

        if (IpUtils::checkIp($ip, config('security.firewall.trusted', [])) || $this->matches('trust', 'ip', $ip, $tenant)) {
            return true;
        }
        // Legacy trust entries were not indexed. Promote known entries on first lookup.
        if ($this->state->read($this->state->key('trust:'.$ip), false)) {
            $this->trust($ip, true, null, 'legacy cache trust import', 'migration');

            return true;
        }

        return false;
    }

    public function restricted(string $type, string $identity, ?string $tenant = null): bool
    {
        $identity = $this->normalize($type, $identity, $tenant);
        if ($type === 'ip' && IpUtils::checkIp($identity, config('security.firewall.blocked', []))) {
            return true;
        }

        return $this->matches('block', $type, $identity, $tenant);
    }

    public function block(string $type, string $identity, int $seconds, ?string $tenant = null, string $reason = 'operator restriction', ?string $incident = null, string $actor = 'application'): void
    {
        if ($seconds < 0 || $seconds > 31536000) {
            throw new \InvalidArgumentException('Restriction duration must be between zero and one year.');
        }
        $identity = $this->normalize($type, $identity, $tenant);
        $this->change('block', $type, $identity, $tenant, $seconds, $reason, $incident, $actor);
    }

    public function unblock(string $type, string $identity, ?string $tenant = null, string $actor = 'application'): void
    {
        $identity = $this->normalize($type, $identity, $tenant);
        $this->change('block', $type, $identity, $tenant, null, 'operator removal', null, $actor);
    }

    public function trust(string $ip, bool $trusted, ?string $tenant = null, string $reason = 'operator trust', string $actor = 'application'): void
    {
        $ip = $this->normalize('ip', $ip, $tenant);
        $this->change('trust', 'ip', $ip, $tenant, $trusted ? 0 : null, $reason, null, $actor);
        if ($tenant === null) {
            $this->state->cache()->forget($this->state->key('trust:'.$ip));
        }
    }

    public function entries(): array
    {
        $entries = [];
        foreach ($this->store()->snapshot()['rules'] as $row) {
            if ($row['kind'] === 'block' && $this->active($row)) {
                $entries[] = $this->decode($row);
            }
        }

        return $entries;
    }

    private function matches(string $kind, string $type, string $identity, ?string $tenant): bool
    {
        $rules = $this->store()->snapshot()['rules'];
        foreach ($tenant === null ? [null] : [null, $tenant] as $scope) {
            $row = $rules[$this->id($kind, $type, $identity, $scope)] ?? null;
            if ($row !== null && $this->active($row)) {
                return true;
            }
        }
        if ($type === 'ip') {
            foreach ($rules as $row) {
                if ($row['kind'] === $kind && $row['type'] === 'ip' && $row['cidr'] && $this->active($row)) {
                    $rule = $this->decode($row);
                    if (($rule['tenant'] === null || $rule['tenant'] === $tenant) && IpUtils::checkIp($identity, $rule['identity'])) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private function active(array $row): bool
    {
        return $row['expires'] === 0 || $row['expires'] > now()->timestamp;
    }

    private function decode(array $row): array
    {
        try {
            return json_decode(Crypt::decryptString($row['encrypted']), true, 32, JSON_THROW_ON_ERROR);
        } catch (\Throwable $error) {
            throw new ControlUnavailable('firewall', $error);
        }
    }

    private function id(string $kind, string $type, string $identity, ?string $tenant): string
    {
        return app(Redactor::class)->fingerprint(json_encode([$kind, $type, $tenant, $identity], JSON_THROW_ON_ERROR));
    }

    private function store(): FirewallStore
    {
        return app(FirewallStore::class);
    }

    private function change(string $kind, string $type, string $identity, ?string $tenant, ?int $seconds, string $reason, ?string $incident, string $actor): void
    {
        if ($actor === '' || strlen($actor) > 255 || strlen($incident ?? '') > 255 || strlen($reason) > 4096) {
            throw new \InvalidArgumentException('Invalid firewall audit metadata.');
        }
        $redactor = app(Redactor::class);
        $metadata = ['reason' => $redactor->clean($reason), 'incident' => $redactor->clean($incident), 'actor' => $redactor->clean($actor)];
        $rule = $seconds === null ? null : array_merge($metadata, ['kind' => $kind, 'type' => $type, 'identity' => $identity, 'tenant' => $tenant, 'expires' => $seconds === 0 ? 0 : now()->timestamp + $seconds, 'cidr' => $type === 'ip' && str_contains($identity, '/')]);
        $this->store()->change($this->id($kind, $type, $identity, $tenant), $rule, array_merge($metadata, ['action' => $kind.($seconds === null ? '.remove' : '.set')]));
    }

    private function normalize(string $type, string $identity, ?string $tenant): string
    {
        if (! in_array($type, ['ip', 'user', 'token', 'session'], true)) {
            throw new \InvalidArgumentException('Invalid identity type.');
        }
        if ($identity === '' || strlen($identity) > 256 || strlen($tenant ?? '') > 255 || preg_match('/[\x00-\x1f\x7f]/', $identity.($tenant ?? ''))) {
            throw new \InvalidArgumentException('Invalid restriction identity.');
        }
        if ($type === 'ip') {
            $parts = explode('/', $identity);
            if (count($parts) > 2 || ! filter_var($parts[0], FILTER_VALIDATE_IP)) {
                throw new \InvalidArgumentException('Invalid IP address.');
            }
            $packed = inet_pton($parts[0]);
            if (isset($parts[1])) {
                if (! ctype_digit($parts[1]) || (int) $parts[1] > strlen($packed) * 8) {
                    throw new \InvalidArgumentException('Invalid network prefix.');
                }
                $bits = (int) $parts[1];
                for ($index = 0; $index < strlen($packed); $index++) {
                    $remaining = max(0, min(8, $bits - $index * 8));
                    $packed[$index] = chr(ord($packed[$index]) & (255 << (8 - $remaining) & 255));
                }

                return inet_ntop($packed).'/'.$bits;
            }

            return inet_ntop($packed);
        }

        return $identity;
    }
}
