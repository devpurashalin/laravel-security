<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Http;

use DevpuraShalin\Security\Contracts\DnsResolver;
use DevpuraShalin\Security\Contracts\OutgoingDestinationPolicy;
use DevpuraShalin\Security\Contracts\TimedDnsResolver;
use DevpuraShalin\Security\Data\ResolvedDestination;
use GuzzleHttp\Psr7\Uri;
use Symfony\Component\HttpFoundation\IpUtils;

final class StrictDestinationPolicy implements OutgoingDestinationPolicy
{
    public function __construct(private DnsResolver $dns) {}

    public function resolve(#[\SensitiveParameter] string $url, float $remainingSeconds): ResolvedDestination
    {
        if ($remainingSeconds <= 0 || strlen($url) > 16384 || str_contains($url, '\\') || preg_match('/[\x00-\x20\x7f]/', $url)) {
            throw new \InvalidArgumentException('Invalid outgoing URL or deadline.');
        }
        $parts = parse_url($url);
        if (! $parts || strtolower($parts['scheme'] ?? '') !== 'https' || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment']) || ($parts['port'] ?? 443) !== 443) {
            throw new \InvalidArgumentException('Only HTTPS on port 443 without credentials/fragments is permitted.');
        }
        $host = $this->host($parts['host'] ?? '');
        $allow = $this->names(config('security.outgoing.allow'));
        $deny = $this->names(config('security.outgoing.deny'));
        if (! in_array($host, $allow, true) || in_array($host, $deny, true)) {
            throw new \InvalidArgumentException('Destination is not allowed.');
        }
        $addresses = filter_var($host, FILTER_VALIDATE_IP) ? [$host] : ($this->dns instanceof TimedDnsResolver ? $this->dns->resolveWithin($host, $remainingSeconds) : $this->dns->resolve($host));
        if ($addresses === [] || count($addresses) > 16) {
            throw new \RuntimeException('DNS answer count exceeds its bounded policy.');
        }
        foreach ($addresses as $address) {
            if (! is_string($address) || ! $this->publicAddress($address)) {
                throw new \InvalidArgumentException('Private, special-use or transition destinations are forbidden.');
            }
        }
        $ip = inet_ntop(inet_pton($addresses[0]));
        try {
            $uri = (new Uri($url))->withScheme('https')->withHost(str_contains($host, ':') ? '['.$host.']' : $host)->withPort(null);
        } catch (\Throwable) {
            throw new \InvalidArgumentException('Invalid outgoing URI.');
        }

        return new ResolvedDestination((string) $uri, $host, 443, $ip);
    }

    private function names(mixed $values): array
    {
        if (! is_array($values) || count($values) > 256) {
            throw new \InvalidArgumentException('Destination configuration must be a bounded exact-name list.');
        }

        return array_map(fn ($value) => is_string($value) ? $this->host($value) : throw new \InvalidArgumentException('Invalid destination name.'), $values);
    }

    private function host(string $host): string
    {
        $host = strtolower($host);
        if (str_starts_with($host, '[') && str_ends_with($host, ']')) {
            $host = substr($host, 1, -1);
        }
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            return inet_ntop(inet_pton($host));
        }
        if (str_ends_with($host, '..')) {
            throw new \InvalidArgumentException('Invalid destination name.');
        }
        $host = rtrim($host, '.');
        if (strlen($host) > 253 || ! preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/D', $host) || preg_match('/^(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*$/D', $host)) {
            throw new \InvalidArgumentException('Invalid or noncanonical numeric destination.');
        }

        return $host;
    }

    private function publicAddress(string $address): bool
    {
        if (! filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return false;
        }
        if (str_contains($address, ':')) {
            return IpUtils::checkIp($address, '2000::/3') && ! IpUtils::checkIp($address, ['2001::/23', '2001:db8::/32', '2002::/16', '3ffe::/16', '3fff::/20']);
        }

        return ! IpUtils::checkIp($address, ['100.64.0.0/10', '169.254.0.0/16', '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4']);
    }
}
