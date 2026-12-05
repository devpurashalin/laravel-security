<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Http;

use DevpuraShalin\Security\Contracts\OutgoingTransport;
use DevpuraShalin\Security\Data\ResolvedDestination;
use DevpuraShalin\Security\Exceptions\ResponseTooLarge;
use GuzzleHttp\Handler\CurlHandler;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use Psr\Http\Message\ResponseInterface;

final class LaravelHttpTransport implements OutgoingTransport
{
    public function __construct(private ?string $caBundle = null)
    {
        if ($caBundle !== null && (! is_file($caBundle) || ! is_readable($caBundle))) {
            throw new \InvalidArgumentException('The trusted CA bundle must be a readable local file.');
        }
    }

    public function send(string $method, #[\SensitiveParameter] ResolvedDestination $destination, #[\SensitiveParameter] array $headers, #[\SensitiveParameter] ?string $body, array $limits): Response
    {
        if (! extension_loaded('curl') || ! defined('CURLOPT_RESOLVE')) {
            throw new \RuntimeException('The guarded transport requires cURL DNS pinning.');
        }
        // 8.3.0 added the aggregate response-header cap fixing CVE-2023-38039.
        if (curl_version()['version_number'] < 0x080300) {
            throw new \RuntimeException('The guarded transport requires libcurl 8.3.0 or newer.');
        }
        $parts = parse_url($destination->url);
        $host = strtolower(trim($parts['host'] ?? '', '[]'));
        if (! $parts || ! in_array($parts['scheme'] ?? '', ['http', 'https'], true) || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment']) || $host !== $destination->host || ($parts['port'] ?? ($parts['scheme'] === 'https' ? 443 : 80)) !== $destination->port || ! filter_var($destination->ip, FILTER_VALIDATE_IP)) {
            throw new \InvalidArgumentException('Pinned destination authority is inconsistent.');
        }
        $maximum = $limits['max_bytes'];
        $sink = new BoundedResponseStream($maximum);
        $pin = $destination->host.':'.$destination->port.':'.(str_contains($destination->ip, ':') ? '['.$destination->ip.']' : $destination->ip);
        $literal = filter_var($destination->host, FILTER_VALIDATE_IP) !== false;
        if ($literal && inet_pton($destination->host) !== inet_pton($destination->ip)) {
            throw new \InvalidArgumentException('A literal address cannot be pinned to a different authority.');
        }
        $factory = new IsolatedHttpFactory(Http::getFacadeRoot());
        $pending = $factory->createPendingRequest()->setHandler(new CurlHandler)->withHeaders($headers)->withOptions([
            'allow_redirects' => false,
            'verify' => $this->caBundle ?? true,
            'proxy' => '',
            'protocols' => ['http', 'https'],
            'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT,
            'cookies' => false,
            'decode_content' => false,
            'idn_conversion' => false,
            'timeout' => $limits['timeout'],
            'connect_timeout' => min($limits['connect_timeout'], $limits['timeout']),
            'read_timeout' => min($limits['read_timeout'], $limits['timeout']),
            'sink' => $sink,
            'curl' => array_replace($literal ? [] : [CURLOPT_RESOLVE => [$pin]], [
                CURLOPT_FRESH_CONNECT => true,
                CURLOPT_FORBID_REUSE => true,
                CURLOPT_LOW_SPEED_LIMIT => 1,
                CURLOPT_LOW_SPEED_TIME => max(1, (int) ceil($limits['read_timeout'])),
            ]),
            'on_headers' => static function (ResponseInterface $response) use ($maximum): void {
                $lengths = $response->getHeader('Content-Length');
                if (count($lengths) > 1 || ($lengths !== [] && (! preg_match('/^[0-9]+$/D', $lengths[0]) || (float) $lengths[0] > $maximum))) {
                    throw new ResponseTooLarge('External response length exceeds its policy.');
                }
            },
            'progress' => static function ($total, $downloaded) use ($maximum): void {
                if ($total > $maximum || $downloaded > $maximum) {
                    throw new ResponseTooLarge('External response exceeds its byte budget.');
                }
            },
        ]);
        $sendOptions = $body === null ? [] : ['body' => $body];
        if ($body !== null) {
            // Preserve Laravel's JSON assertion/event metadata without re-encoding
            // the byte-verified body. Other raw representations remain untouched.
            try {
                $data = json_decode($body, true, 64, JSON_THROW_ON_ERROR);
                if (is_array($data)) {
                    $sendOptions['laravel_data'] = $data;
                }
            } catch (\JsonException) {
                // A raw transport body is not necessarily JSON.
            }
        }
        $response = $pending->send($method, $destination->url, $sendOptions);
        // Laravel test fakes do not invoke Guzzle sinks; retain the same byte gate.
        if (strlen($response->body()) > $maximum) {
            throw new ResponseTooLarge('External response exceeds its byte budget.');
        }

        return $response;
    }
}
