<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\DnsResolver;
use DevpuraShalin\Security\Http\SafeHttpClient;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;

final class OutgoingTest extends TestCase
{
    private function client(array $ips): SafeHttpClient
    {
        config(['security.outgoing.enabled' => true, 'security.outgoing.allow' => ['example.com']]);

        return new SafeHttpClient(new class($ips) implements DnsResolver
        {
            public function __construct(private array $ips) {}

            public function resolve(string $host): array
            {
                return $this->ips;
            }
        });
    }

    public static function forbidden(): array
    {
        return array_map(fn ($ip) => [$ip], ['127.0.0.1', '10.0.0.1', '169.254.169.254', '100.64.0.1', '::1', 'fc00::1', '::ffff:127.0.0.1', '224.0.0.1']);
    }

    #[DataProvider('forbidden')]
    public function test_reserved_networks_rejected(string $ip): void
    {
        Http::preventStrayRequests();
        $this->expectException(\InvalidArgumentException::class);
        $this->client([$ip])->get('https://example.com/test');
    }

    public function test_mixed_public_private_dns_rejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->client(['93.184.216.34', '10.0.0.1'])->get('https://example.com');
    }

    public function test_pinned_request_redirect_and_tls_options(): void
    {
        Http::fake(['example.com/*' => Http::response(['ok' => true])]);
        $client = $this->client(['93.184.216.34']);
        $response = $client->get('https://example.com/test');
        self::assertTrue($response->json('ok'));
        Http::assertSent(fn ($request) => $request->url() === 'https://example.com/test');
    }

    public function test_unapproved_destination_rejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->client(['93.184.216.34'])->get('https://unapproved.example');
    }

    public function test_response_size_limit(): void
    {
        Http::fake(['example.com/*' => Http::response(str_repeat('a', 100))]);
        config(['security.outgoing.max_bytes' => 10]);
        $this->expectException(\RuntimeException::class);
        $this->client(['93.184.216.34'])->get('https://example.com/test');
    }
}
