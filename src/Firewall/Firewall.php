<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Firewall;

use DevpuraShalin\Security\Services\State;
use Illuminate\Contracts\Cache\LockProvider;
use Symfony\Component\HttpFoundation\IpUtils;

final class Firewall
{
    public function __construct(private State $state) {}

    public function trusted(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP)) {
            $ip = inet_ntop(inet_pton($ip));
        }

        return IpUtils::checkIp($ip, config('security.firewall.trusted', [])) || $this->state->cache()->get($this->state->key('trust:'.$ip), false);
    }

    public function restricted(string $type, string $identity, ?string $tenant = null): bool
    {
        if ($type === 'ip' && IpUtils::checkIp($identity, config('security.firewall.blocked', []))) {
            return true;
        }

        return $this->state->cache()->has($this->restrictionKey($type, $identity, $tenant));
    }

    public function block(string $type, string $identity, int $seconds, ?string $tenant = null): void
    {
        if ($seconds < 0) {
            throw new \InvalidArgumentException('Restriction duration must be non-negative.');
        }
        if (! in_array($type, ['ip', 'user', 'token'])) {
            throw new \InvalidArgumentException('Invalid identity type');
        }
        if ($type === 'ip' && ! filter_var($identity, FILTER_VALIDATE_IP)) {
            throw new \InvalidArgumentException('Invalid IP address');
        }
        $this->mutate($type, $identity, $seconds, $tenant);
    }

    public function unblock(string $type, string $identity, ?string $tenant = null): void
    {
        $this->mutate($type, $identity, null, $tenant);
    }

    public function trust(string $ip, bool $trusted): void
    {
        if (! filter_var($ip, FILTER_VALIDATE_IP)) {
            throw new \InvalidArgumentException('Invalid IP');
        }
        $ip = inet_ntop(inet_pton($ip));
        $key = $this->state->key('trust:'.$ip);
        if ($trusted) {
            $this->state->cache()->forever($key, true);
        } else {
            $this->state->cache()->forget($key);
        }
    }

    public function entries(): array
    {
        return array_values(array_filter($this->state->cache()->get($this->state->key('firewall:index'), []), fn ($entry) => $entry['expires'] === 0 || $entry['expires'] > time()));
    }

    private function restrictionKey(string $type, string $identity, ?string $tenant): string
    {
        if ($type === 'ip' && filter_var($identity, FILTER_VALIDATE_IP)) {
            $identity = inet_ntop(inet_pton($identity));
        }

        return $this->state->key('block:'.json_encode([$type, $tenant, $identity], JSON_THROW_ON_ERROR));
    }

    private function mutate(string $type, string $identity, ?int $seconds, ?string $tenant): void
    {
        if (strlen($identity) > 256 || strlen($tenant ?? '') > 255) {
            throw new \InvalidArgumentException('Restriction identity is too long.');
        }
        $cache = $this->state->cache();
        $store = $cache->getStore();
        if (! $store instanceof LockProvider) {
            throw new \RuntimeException('Firewall management requires a lock-capable cache store.');
        }
        $store->lock($this->state->key('firewall:index:lock'), 10)->block(3, function () use ($type, $identity, $seconds, $tenant, $cache) {
            $key = $this->restrictionKey($type, $identity, $tenant);
            $entries = array_values(array_filter($this->entries(), fn ($entry) => $this->restrictionKey($entry['type'], $entry['identity'], $entry['tenant']) !== $key));
            if ($seconds !== null) {
                if (count($entries) >= 10000) {
                    throw new \RuntimeException('Firewall restriction capacity exceeded.');
                }
                $entries[] = ['type' => $type, 'identity' => $identity, 'tenant' => $tenant, 'expires' => $seconds > 0 ? time() + $seconds : 0];
                if ($seconds > 0) {
                    $cache->put($key, true, $seconds);
                } else {
                    $cache->forever($key, true);
                }
            } else {
                $cache->forget($key);
            }
            $cache->forever($this->state->key('firewall:index'), $entries);
        });
    }
}
