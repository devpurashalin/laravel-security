<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\DnsResolver;
use DevpuraShalin\Security\Exceptions\OutgoingRequestFailed;
use DevpuraShalin\Security\Http\SafeHttpClient;
use DevpuraShalin\Security\Tests\TestCase;
use GuzzleHttp\Psr7\Uri;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;

final class OutgoingPolicyTest extends TestCase
{
    private function client(array $addresses = ['93.184.216.34']): SafeHttpClient
    {
        config(['security.outgoing.enabled' => true, 'security.outgoing.allow' => ['example.com', 'other.example']]);

        return new SafeHttpClient(new class($addresses) implements DnsResolver
        {
            public function __construct(private array $addresses) {}

            public function resolve(string $host): array
            {
                return $this->addresses;
            }
        });
    }

    public static function forbiddenUrls(): array
    {
        return array_map(fn ($url) => [$url], ['http://example.com', 'https://example.com:444', 'https://user:password@example.com', 'https://example.com/#fragment', 'https://example.com\\@127.0.0.1', "https://example.com/\r\nHost: evil", 'https://2130706433', 'https://0x7f000001', 'https://0177.0.0.1', 'https://127.0.0.01', 'https://[fe80::1%25eth0]', 'https://example.com..', 'https://example.com%2e', 'https://example.com@other.invalid']);
    }

    #[DataProvider('forbiddenUrls')]
    public function test_ambiguous_or_unauthorized_urls_are_rejected_before_transport(string $url): void
    {
        Http::preventStrayRequests();
        $this->expectException(\InvalidArgumentException::class);
        $this->client()->get($url);
    }

    public static function specialAddresses(): array
    {
        return array_map(fn ($address) => [$address], ['192.0.2.1', '192.88.99.1', '198.51.100.1', '203.0.113.1', '198.18.0.1', '240.0.0.1', '64:ff9b::7f00:1', '64:ff9b:1::1', '2001:db8::1', '2002:7f00:1::1', '2001::1', '3ffe::1', '3fff::1', '4000::1', '::ffff:8.8.8.8']);
    }

    #[DataProvider('specialAddresses')]
    public function test_special_and_transition_addresses_cannot_reach_transport(string $address): void
    {
        Http::preventStrayRequests();
        $this->expectException(\InvalidArgumentException::class);
        $this->client([$address])->get('https://example.com');
    }

    public function test_all_dns_answers_are_checked_and_dns_count_is_bounded(): void
    {
        Http::preventStrayRequests();
        $this->expectException(\RuntimeException::class);
        $this->client(array_fill(0, 17, '93.184.216.34'))->get('https://example.com');
    }

    public function test_pinned_options_cannot_inherit_host_global_tls_proxy_or_uri_mutations(): void
    {
        $options = [];
        Http::globalOptions(['verify' => false, 'proxy' => 'http://127.0.0.1:9', 'headers' => ['Authorization' => 'global-fixture-secret'], 'curl' => [CURLOPT_CONNECT_TO => ['example.com:443:127.0.0.1:9']]]);
        Http::globalRequestMiddleware(fn ($request) => $request->withUri(new Uri('https://host-global.invalid/native')));
        Http::fake(function ($request, $requestOptions) use (&$options) {
            $options[] = $requestOptions;

            return Http::response(['ok' => true]);
        });
        $this->client()->get('https://example.com/guarded');
        Http::assertSent(fn ($request) => $request->url() === 'https://example.com/guarded' && ! $request->hasHeader('Authorization'));
        self::assertTrue($options[0]['verify']);
        self::assertSame('', $options[0]['proxy']);
        self::assertFalse($options[0]['allow_redirects']);
        self::assertFalse($options[0]['decode_content']);
        self::assertSame(['example.com:443:93.184.216.34'], $options[0]['curl'][CURLOPT_RESOLVE]);
        self::assertArrayNotHasKey(CURLOPT_CONNECT_TO, $options[0]['curl']);
        Http::get('https://example.com/native');
        Http::assertSent(fn ($request) => $request->url() === 'https://host-global.invalid/native' && $request->hasHeader('Authorization', 'global-fixture-secret'));
        self::assertFalse($options[1]['verify']);
    }

    public function test_ipv6_pin_and_host_normalization_are_explicit(): void
    {
        $options = [];
        Http::fake(function ($request, $requestOptions) use (&$options) {
            $options = $requestOptions;

            return Http::response('ok');
        });
        $this->client(['2606:4700:4700::1111'])->get('HTTPS://EXAMPLE.COM./test');
        self::assertSame(['example.com:443:[2606:4700:4700::1111]'], $options['curl'][CURLOPT_RESOLVE]);
        Http::assertSent(fn ($request) => $request->url() === 'https://example.com/test');
    }

    public function test_redirect_revalidates_dns_and_never_forwards_caller_headers_cross_origin(): void
    {
        config(['security.outgoing.redirects' => 1]);
        Http::fake(['example.com/*' => Http::response('', 302, ['Location' => 'https://other.example/end']), 'other.example/*' => Http::response('ok')]);
        $this->client()->send('GET', 'https://example.com/start', ['secret' => 'first-hop-query'], ['Authorization' => 'Bearer fixture-token', 'Cookie' => 'fixture-session', 'X-Application-Credential' => 'fixture-custom']);
        Http::assertSent(fn ($request) => str_contains($request->url(), 'first-hop-query') && $request->hasHeader('Authorization'));
        Http::assertSent(fn ($request) => $request->url() === 'https://other.example/end' && ! $request->hasHeader('Authorization') && ! $request->hasHeader('Cookie') && ! $request->hasHeader('X-Application-Credential'));
    }

    public function test_rebinding_on_a_same_origin_redirect_is_rejected_before_the_second_request(): void
    {
        config(['security.outgoing.enabled' => true, 'security.outgoing.allow' => ['example.com'], 'security.outgoing.redirects' => 1]);
        Http::fake(['example.com/*' => Http::response('', 302, ['Location' => '/next'])]);
        $client = new SafeHttpClient(new class implements DnsResolver
        {
            private int $calls = 0;

            public function resolve(string $host): array
            {
                return ++$this->calls === 1 ? ['93.184.216.34'] : ['127.0.0.1'];
            }
        });
        try {
            $client->get('https://example.com/start');
            self::fail('A redirect cannot accept a rebound private address.');
        } catch (\InvalidArgumentException) {
            Http::assertSentCount(1);
        }
    }

    public function test_body_and_credentials_are_never_replayed_to_another_origin(): void
    {
        config(['security.outgoing.redirects' => 1]);
        Http::fake(['example.com/*' => Http::response('', 307, ['Location' => 'https://other.example/end'])]);
        try {
            $this->client()->send('POST', 'https://example.com/start', ['password' => 'fixture-private'], ['Authorization' => 'Bearer fixture-token']);
            self::fail('A redirect must not forward an operation body across origins.');
        } catch (OutgoingRequestFailed $error) {
            self::assertSame('cross_origin_body_redirect', $error->reason);
            Http::assertSentCount(1);
        }
    }

    public function test_http_failure_exception_contains_no_remote_body_url_credentials_or_cause(): void
    {
        Http::fake(['example.com/*' => Http::response('private-response-password', 500)]);
        $previous = ini_get('zend.exception_ignore_args');
        ini_set('zend.exception_ignore_args', '0');
        try {
            $this->client()->send('POST', 'https://example.com/private?token=private-query-token', ['password' => 'private-request-password'], ['Authorization' => 'Bearer private-header-token']);
            self::fail('The remote failure must be explicit.');
        } catch (OutgoingRequestFailed $error) {
            self::assertSame(500, $error->responseStatus);
            self::assertNull($error->getPrevious());
            $diagnostic = $error->getMessage().json_encode($error->getTrace(), JSON_THROW_ON_ERROR);
            foreach (['private-response-password', 'private-query-token', 'private-request-password', 'private-header-token'] as $secret) {
                self::assertStringNotContainsString($secret, $diagnostic);
            }
        } finally {
            ini_set('zend.exception_ignore_args', $previous);
        }
    }

    public function test_recursive_or_large_request_data_is_rejected_before_serialization(): void
    {
        $data = [];
        $data['self'] = &$data;
        $this->expectException(\InvalidArgumentException::class);
        $this->client()->send('POST', 'https://example.com', $data);
    }

    public function test_host_header_and_control_bytes_are_not_sent(): void
    {
        Http::preventStrayRequests();
        $this->expectException(\InvalidArgumentException::class);
        $this->client()->send('GET', 'https://example.com', headers: ['Host' => '169.254.169.254']);
    }

    public function test_redirect_loop_is_bounded(): void
    {
        config(['security.outgoing.redirects' => 2]);
        Http::fake(['example.com/*' => Http::response('', 302, ['Location' => '/start'])]);
        try {
            $this->client()->get('https://example.com/start');
            self::fail('Redirect loops cannot continue.');
        } catch (OutgoingRequestFailed $error) {
            self::assertSame('redirect_loop', $error->reason);
            Http::assertSentCount(1);
        }
    }

    public static function invalidHeaders(): array
    {
        return [[['X-Fixture' => "value\r\nAuthorization: secret"]], [['X-Fixture' => 12]], [[str_repeat('a', 129) => 'value']], [['X-Fixture' => str_repeat('a', 4097)]], [['Transfer-Encoding' => 'chunked']]];
    }

    #[DataProvider('invalidHeaders')]
    public function test_header_value_and_name_budgets_are_enforced_before_network(array $headers): void
    {
        Http::preventStrayRequests();
        $this->expectException(\InvalidArgumentException::class);
        $this->client()->send('GET', 'https://example.com', headers: $headers);
    }

    public static function invalidLimits(): array
    {
        return [['timeout', 0], ['timeout', '10'], ['connect_timeout', 31], ['read_timeout', 61], ['max_bytes', 16777217], ['redirects', 6]];
    }

    #[DataProvider('invalidLimits')]
    public function test_invalid_resource_limits_cannot_disable_guards(string $key, mixed $value): void
    {
        $client = $this->client();
        config(['security.outgoing.'.$key => $value]);
        Http::preventStrayRequests();
        $this->expectException(\InvalidArgumentException::class);
        $client->get('https://example.com');
    }

    public function test_json_encoding_failure_does_not_expose_raw_input_or_a_cause(): void
    {
        try {
            $this->client()->send('POST', 'https://example.com', ['password' => "\xffprivate-value"]);
            self::fail('Invalid UTF-8 must fail safely before sending.');
        } catch (\InvalidArgumentException $error) {
            self::assertSame('Invalid outgoing JSON data.', $error->getMessage());
            self::assertNull($error->getPrevious());
        }
    }

    public function test_nonfinite_request_numbers_are_rejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->client()->send('POST', 'https://example.com', ['amount' => INF]);
    }

    public function test_get_data_preserves_an_existing_query_without_transferring_it_to_redirects(): void
    {
        Http::fake(['example.com/*' => Http::response('ok')]);
        $this->client()->send('GET', 'https://example.com/test?original=one', ['later' => 'two']);
        Http::assertSent(fn ($request) => $request['original'] === 'one' && $request['later'] === 'two');
    }

    public function test_same_origin_303_changes_to_get_without_replaying_body(): void
    {
        config(['security.outgoing.redirects' => 1]);
        Http::fakeSequence()->push('', 303, ['Location' => '/end'])->push('ok');
        $this->client()->send('POST', 'https://example.com/start', ['password' => 'synthetic-private']);
        Http::assertSent(fn ($request) => $request->url() === 'https://example.com/end' && $request->method() === 'GET' && $request->body() === '');
    }

    public function test_non_get_302_is_not_silently_reinterpreted_or_reexecuted(): void
    {
        config(['security.outgoing.redirects' => 1]);
        Http::fake(['example.com/*' => Http::response('', 302, ['Location' => '/end'])]);
        try {
            $this->client()->send('POST', 'https://example.com/start', ['amount' => 1]);
            self::fail('Unsafe method redirects require a deliberate new operation.');
        } catch (OutgoingRequestFailed $error) {
            self::assertSame('unsafe_method_redirect', $error->reason);
            Http::assertSentCount(1);
        }
    }

    public function test_redirect_budget_is_a_real_failure(): void
    {
        config(['security.outgoing.redirects' => 1]);
        Http::fakeSequence()->push('', 302, ['Location' => '/second'])->push('', 302, ['Location' => '/third']);
        try {
            $this->client()->get('https://example.com/start');
            self::fail('A redirect chain cannot exceed its budget.');
        } catch (OutgoingRequestFailed $error) {
            self::assertSame('redirect_budget', $error->reason);
            Http::assertSentCount(2);
        }
    }

    public function test_missing_redirect_location_is_a_real_failure(): void
    {
        config(['security.outgoing.redirects' => 1]);
        Http::fake(['example.com/*' => Http::response('', 302)]);
        try {
            $this->client()->get('https://example.com/start');
            self::fail('A configured redirect needs an unambiguous destination.');
        } catch (OutgoingRequestFailed $error) {
            self::assertSame('invalid_redirect', $error->reason);
        }
    }

    public function test_approved_literal_ips_do_not_depend_on_dns_or_malformed_ipv6_resolve_keys(): void
    {
        foreach (['8.8.8.8', '2606:4700:4700::1111'] as $ip) {
            config(['security.outgoing.enabled' => true, 'security.outgoing.allow' => [$ip]]);
            $options = [];
            Http::fake(function ($request, $requestOptions) use (&$options) {
                $options = $requestOptions;

                return Http::response('literal-response');
            });
            $client = new SafeHttpClient(new class implements DnsResolver
            {
                public function resolve(string $host): array
                {
                    throw new \LogicException('A literal address must not invoke DNS.');
                }
            });
            $url = 'https://'.(str_contains($ip, ':') ? '['.$ip.']' : $ip).'/';
            self::assertSame('literal-response', $client->get($url)->body());
            self::assertArrayNotHasKey(CURLOPT_RESOLVE, $options['curl']);
        }
    }
}
