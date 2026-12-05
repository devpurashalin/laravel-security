<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Http;

use DevpuraShalin\Security\Contracts\DnsResolver;
use DevpuraShalin\Security\Contracts\OutgoingDestinationPolicy;
use DevpuraShalin\Security\Contracts\OutgoingTransport;
use DevpuraShalin\Security\Data\ResolvedDestination;
use DevpuraShalin\Security\Exceptions\OutgoingRequestFailed;
use DevpuraShalin\Security\Services\OperationalReporter;
use GuzzleHttp\Psr7\Uri;
use GuzzleHttp\Psr7\UriResolver;
use Illuminate\Http\Client\Response;

final class SafeHttpClient
{
    public function __construct(private DnsResolver $dns, private ?OutgoingDestinationPolicy $destinations = null, private ?OutgoingTransport $transport = null) {}

    public function get(#[\SensitiveParameter] string $url): Response
    {
        return $this->send('GET', $url);
    }

    public function send(string $method, #[\SensitiveParameter] string $url, #[\SensitiveParameter] array $data = [], #[\SensitiveParameter] array $headers = []): Response
    {
        if (! in_array($method, ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'], true)) {
            throw new \InvalidArgumentException('Unsupported outgoing method.');
        }
        if (! config('security.outgoing.enabled')) {
            throw new \LogicException('Outgoing protection must be explicitly enabled.');
        }
        $limits = [
            'timeout' => $this->limit('timeout', 10, 120),
            'connect_timeout' => $this->limit('connect_timeout', 3, 30),
            'read_timeout' => $this->limit('read_timeout', 5, 60),
            'max_bytes' => $this->limit('max_bytes', 2097152, 16777216),
        ];
        $redirects = config('security.outgoing.redirects', 0);
        if (! is_int($redirects) || $redirects < 0 || $redirects > 5) {
            throw new \InvalidArgumentException('Invalid redirect budget.');
        }
        $deadline = hrtime(true) / 1e9 + $limits['timeout'];
        $this->headers($headers);
        $nodes = 2048;
        $dataBytes = 0;
        $this->data($data, $nodes, $dataBytes);
        if (strlen($url) > 16384 || str_contains($url, '\\') || preg_match('/[\x00-\x20\x7f]/', $url)) {
            throw new \InvalidArgumentException('Invalid outgoing URL.');
        }
        $body = null;
        if (in_array($method, ['GET', 'HEAD'], true)) {
            if ($data !== []) {
                $query = http_build_query($data, '', '&', PHP_QUERY_RFC3986);
                $uri = $this->uri($url);
                $url = (string) $uri->withQuery(($uri->getQuery() !== '' ? $uri->getQuery().'&' : '').$query);
            }
        } else {
            try {
                $body = json_encode($data, JSON_THROW_ON_ERROR, 32);
            } catch (\Throwable) {
                throw new \InvalidArgumentException('Invalid outgoing JSON data.');
            }
            if (strlen($body) > $this->limit('request_max_bytes', 1048576, 16777216)) {
                throw new \InvalidArgumentException('Outgoing request exceeds its byte budget.');
            }
        }
        $policy = $this->destinations ?? new StrictDestinationPolicy($this->dns);
        $transport = $this->transport ?? new LaravelHttpTransport(config('security.outgoing.ca_bundle'));
        $visited = [];
        for ($hop = 0; ; $hop++) {
            $remaining = $deadline - hrtime(true) / 1e9;
            if ($remaining <= 0) {
                throw new OutgoingRequestFailed('deadline');
            }
            try {
                $destination = $policy->resolve($url, $remaining);
            } catch (\InvalidArgumentException $error) {
                $this->metric(null, 'policy_error', 0);
                throw $error;
            } catch (\Throwable) {
                $this->metric(null, 'transport_error', 0);
                throw new OutgoingRequestFailed('dns_or_destination_unavailable');
            }
            $limits['timeout'] = $deadline - hrtime(true) / 1e9;
            if ($limits['timeout'] <= 0) {
                throw new OutgoingRequestFailed('deadline');
            }
            if (isset($visited[$destination->url])) {
                throw new OutgoingRequestFailed('redirect_loop');
            }
            $visited[$destination->url] = true;
            $hopStarted = hrtime(true);
            try {
                $response = $transport->send($method, $destination, $headers, $body, $limits);
            } catch (\Throwable) {
                $this->metric($destination, 'transport_error', (hrtime(true) - $hopStarted) / 1e6);
                throw new OutgoingRequestFailed('transport_or_response_policy');
            }
            if (hrtime(true) / 1e9 > $deadline) {
                throw new OutgoingRequestFailed('deadline');
            }
            $this->metric($destination, $response->status() >= 500 ? 'server_error' : ($response->status() >= 400 ? 'client_error' : ($response->status() >= 300 ? 'redirect' : 'success')), (hrtime(true) - $hopStarted) / 1e6);
            if ($response->failed()) {
                throw new OutgoingRequestFailed('remote_http_failure', $response->status());
            }
            if ($redirects === 0 || ! in_array($response->status(), [301, 302, 303, 307, 308], true)) {
                return $response;
            }
            if ($hop >= $redirects) {
                throw new OutgoingRequestFailed('redirect_budget');
            }
            $locations = $response->toPsrResponse()->getHeader('Location');
            if (count($locations) !== 1 || $locations[0] === '' || strlen($locations[0]) > 16384 || preg_match('/[\x00-\x20\x7f]/', $locations[0]) || str_contains($locations[0], '\\')) {
                throw new OutgoingRequestFailed('invalid_redirect');
            }
            try {
                $target = UriResolver::resolve($this->uri($destination->url), $this->uri($locations[0]));
            } catch (\Throwable) {
                throw new OutgoingRequestFailed('invalid_redirect');
            }
            $origin = $this->uri($destination->url);
            $sameOrigin = $origin->getScheme() === $target->getScheme() && $origin->getHost() === $target->getHost() && $origin->getPort() === $target->getPort();
            if (! $sameOrigin) {
                if (! in_array($method, ['GET', 'HEAD'], true)) {
                    throw new OutgoingRequestFailed('cross_origin_body_redirect');
                }
                $headers = []; // Never forward any caller credential/metadata to another origin.
            }
            if ($response->status() === 303) {
                $method = $method === 'HEAD' ? 'HEAD' : 'GET';
                $body = null;
            } elseif (in_array($response->status(), [301, 302], true) && ! in_array($method, ['GET', 'HEAD'], true)) {
                throw new OutgoingRequestFailed('unsafe_method_redirect');
            }
            $url = (string) $target;
        }
    }

    private function metric(#[\SensitiveParameter] ?ResolvedDestination $destination, string $outcome, float $milliseconds): void
    {
        if (config('security.outgoing.metrics.enabled')) {
            try {
                app(HttpMetrics::class)->record($destination, $outcome, $milliseconds);
            } catch (\Throwable $error) {
                app(OperationalReporter::class)->error('outgoing.metrics_unavailable', $error);
            }
        }
    }

    private function limit(string $key, int $default, int $maximum): int
    {
        $value = config('security.outgoing.'.$key, $default);
        if (! is_int($value) || $value < 1 || $value > $maximum) {
            throw new \InvalidArgumentException('Invalid outgoing resource policy.');
        }

        return $value;
    }

    private function uri(#[\SensitiveParameter] string $url): Uri
    {
        try {
            return new Uri($url);
        } catch (\Throwable) {
            throw new \InvalidArgumentException('Invalid outgoing URL.');
        }
    }

    private function headers(#[\SensitiveParameter] array $headers): void
    {
        if (count($headers) > 64) {
            throw new \InvalidArgumentException('Too many outgoing headers.');
        }
        $bytes = 0;
        foreach ($headers as $name => $values) {
            if (! is_string($name) || strlen($name) > 128 || ! preg_match('/^[A-Za-z0-9!#$%&\x27*+.^_`|~-]+$/D', $name) || in_array(strtolower($name), ['host', 'content-length', 'transfer-encoding', 'connection', 'upgrade', 'te', 'trailer', 'expect', 'proxy-authorization'], true)) {
                throw new \InvalidArgumentException('Unsafe outgoing header.');
            }
            foreach (is_array($values) ? $values : [$values] as $value) {
                if (! is_string($value) || strlen($value) > 4096 || preg_match('/[\x00-\x1f\x7f]/', $value)) {
                    throw new \InvalidArgumentException('Invalid outgoing header value.');
                }
                $bytes += strlen($name) + strlen($value);
                if ($bytes > 16384) {
                    throw new \InvalidArgumentException('Outgoing headers exceed their byte budget.');
                }
            }
        }
    }

    private function data(#[\SensitiveParameter] mixed $value, int &$nodes, int &$bytes, int $depth = 0): void
    {
        if (--$nodes < 0 || $depth > 32 || (is_float($value) && ! is_finite($value)) || (is_string($value) && strlen($value) > 1048576)) {
            throw new \InvalidArgumentException('Outgoing request structure exceeds its budget.');
        }
        if (is_array($value)) {
            foreach ($value as $key => $child) {
                if (strlen((string) $key) > 256) {
                    throw new \InvalidArgumentException('Outgoing data key exceeds its budget.');
                }
                $bytes += strlen((string) $key);
                $this->data($child, $nodes, $bytes, $depth + 1);
            }
        } elseif (is_string($value)) {
            $bytes += strlen($value);
        } elseif (! is_scalar($value) && $value !== null) {
            throw new \InvalidArgumentException('Outgoing data must contain bounded scalar values.');
        }
        if ($bytes > 1048576) {
            throw new \InvalidArgumentException('Outgoing data exceeds its aggregate byte budget.');
        }
    }
}
