<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Http;

use DevpuraShalin\Security\Contracts\DnsResolver;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use Symfony\Component\HttpFoundation\IpUtils;

final class SafeHttpClient
{
    public function __construct(private DnsResolver $dns) {}

    public function get(string $url): Response
    {
        return $this->send('GET', $url);
    }

    public function send(string $method, string $url, array $data = [], array $headers = []): Response
    {
        if (! in_array($method, ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'])) {
            throw new \InvalidArgumentException('Unsupported outgoing method.');
        }
        if (! config('security.outgoing.enabled')) {
            throw new \LogicException('Outgoing protection must be explicitly enabled.');
        }
        $parts = parse_url($url);
        if (! $parts || ($parts['scheme'] ?? '') !== 'https' || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment']) || isset($parts['port']) && $parts['port'] !== 443) {
            throw new \InvalidArgumentException('Only HTTPS destinations on port 443 are permitted.');
        }
        $host = strtolower($parts['host'] ?? '');
        if (! in_array($host, config('security.outgoing.allow')) || in_array($host, config('security.outgoing.deny'))) {
            throw new \InvalidArgumentException('Destination is not allowed.');
        }
        $resolved = $this->dns->resolve($host);
        if (! $resolved) {
            throw new \RuntimeException('Empty DNS result.');
        }
        $ips = [];
        foreach ($resolved as $ip) {
            if (! $ip || ! filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) || IpUtils::checkIp($ip, ['100.64.0.0/10', '169.254.0.0/16', '192.0.0.0/24', '198.18.0.0/15', '224.0.0.0/4', '::ffff:0:0/96', '2001::/23', 'ff00::/8'])) {
                throw new \InvalidArgumentException('Private/reserved destinations are forbidden.');
            }
            $ips[] = $ip;
        }
        if (! defined('CURLOPT_RESOLVE')) {
            throw new \RuntimeException('cURL DNS pinning is required.');
        }
        $max = (int) config('security.outgoing.max_bytes');

        $response = Http::withHeaders($headers)->timeout(config('security.outgoing.timeout'))->withOptions(['decode_content' => false, 'allow_redirects' => false, 'verify' => true, 'proxy' => '', 'curl' => [CURLOPT_RESOLVE => [$host.':443:'.(str_contains($ips[0], ':') ? '['.$ips[0].']' : $ips[0])]], 'progress' => function ($total, $downloaded) use ($max) {
            if ($total > $max || $downloaded > $max) {
                throw new \RuntimeException('External response exceeds size limit.');
            }
        }])->send($method, $url, $method === 'GET' ? ['query' => $data] : ['json' => $data])->throw();
        if (strlen($response->body()) > $max) {
            throw new \RuntimeException('External response exceeds size limit.');
        }

        return $response;
    }
}
