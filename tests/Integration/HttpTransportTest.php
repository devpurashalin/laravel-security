<?php

namespace DevpuraShalin\Security\Tests\Integration;

use DevpuraShalin\Security\Exceptions\OutgoingRequestFailed;
use DevpuraShalin\Security\Tests\Fixtures\ControlledHttpServer;
use DevpuraShalin\Security\Tests\TestCase;
use PHPUnit\Framework\Attributes\Group;

#[Group('integration')]
#[Group('http-transport')]
final class HttpTransportTest extends TestCase
{
    private ControlledHttpServer $server;

    protected function setUp(): void
    {
        parent::setUp();
        config(['security.outgoing.enabled' => true]);
        $this->server = new ControlledHttpServer;
    }

    protected function tearDown(): void
    {
        $this->server->close();
        parent::tearDown();
    }

    public function test_owned_http_and_https_servers_use_real_pins_and_verified_tls(): void
    {
        foreach ([false, true] as $tls) {
            $response = $this->server->client()->get($this->server->url('/echo', $tls));
            self::assertSame(200, $response->status());
            self::assertSame('/echo', $response->json('path'));
            self::assertSame(hash('sha256', ''), $response->json('body_sha256'));
        }
        self::assertCount(2, $this->server->requests());
    }

    public function test_self_signed_certificate_is_rejected_without_explicit_fixture_trust(): void
    {
        $this->expectException(OutgoingRequestFailed::class);
        $this->server->client(false)->get($this->server->url('/echo'));
    }

    public function test_hostname_verification_remains_enabled_with_a_trusted_test_certificate(): void
    {
        $this->expectException(OutgoingRequestFailed::class);
        $this->server->client()->get($this->server->url('/echo', host: 'wrong-fixture.test'));
    }

    public function test_chunked_actual_bytes_are_bounded_without_content_length(): void
    {
        config(['security.outgoing.max_bytes' => 512]);
        $this->expectException(OutgoingRequestFailed::class);
        $this->server->client()->get($this->server->url('/chunked'));
    }

    public function test_valid_chunked_response_below_the_limit_completes_normally(): void
    {
        config(['security.outgoing.max_bytes' => 8192]);
        $response = $this->server->client()->get($this->server->url('/chunked'));
        self::assertSame(str_repeat('x', 4096), $response->body());
    }

    public function test_declared_oversize_aborts_at_headers_before_the_server_body_delay(): void
    {
        config(['security.outgoing.max_bytes' => 512]);
        $started = microtime(true);
        try {
            $this->server->client()->get($this->server->url('/declared'));
            self::fail('An oversized declared response must be rejected.');
        } catch (OutgoingRequestFailed) {
            self::assertLessThan(2, microtime(true) - $started);
        }
    }

    public function test_native_header_allocation_cap_rejects_an_oversized_header_block(): void
    {
        $this->expectException(OutgoingRequestFailed::class);
        $this->server->client()->get($this->server->url('/headers'));
    }

    public function test_real_response_stall_obeys_the_total_deadline(): void
    {
        config(['security.outgoing.timeout' => 1, 'security.outgoing.read_timeout' => 1]);
        $started = microtime(true);
        try {
            $this->server->client()->get($this->server->url('/stall'));
            self::fail('The stalled peer cannot wait indefinitely.');
        } catch (OutgoingRequestFailed) {
            self::assertLessThan(2.5, microtime(true) - $started);
        }
    }

    public function test_real_cross_origin_redirect_drops_every_caller_credential_header(): void
    {
        config(['security.outgoing.redirects' => 1]);
        $response = $this->server->client()->send('GET', $this->server->url('/redirect'), headers: ['Authorization' => 'Bearer synthetic-fixture', 'Cookie' => 'synthetic-session', 'X-Application-Credential' => 'synthetic-custom']);
        self::assertFalse($response->json('authorization_present'));
        self::assertFalse($response->json('cookie_present'));
        self::assertFalse($response->json('custom_present'));
        $requests = $this->server->requests();
        self::assertCount(2, $requests);
        self::assertTrue($requests[0]['authorization_present']);
    }

    public function test_real_same_origin_redirect_preserves_explicit_headers_and_json_body_bytes(): void
    {
        config(['security.outgoing.redirects' => 1]);
        $response = $this->server->client()->send('GET', $this->server->url('/redirect-relative'), headers: ['Authorization' => 'Bearer synthetic-fixture']);
        self::assertTrue($response->json('authorization_present'));
        $body = ['value' => 'hello'];
        $response = $this->server->client()->send('POST', $this->server->url('/echo'), $body);
        self::assertSame(hash('sha256', json_encode($body, JSON_THROW_ON_ERROR)), $response->json('body_sha256'));
    }

    public function test_compressed_content_is_not_silently_decompressed_beyond_the_byte_budget(): void
    {
        config(['security.outgoing.max_bytes' => 256]);
        $response = $this->server->client()->get($this->server->url('/gzip'));
        self::assertSame('gzip', $response->header('Content-Encoding'));
        self::assertLessThan(256, strlen($response->body()));
    }

    public function test_redirect_outside_owned_fixture_policy_never_contacts_the_metadata_target(): void
    {
        config(['security.outgoing.redirects' => 1]);
        try {
            $this->server->client()->get($this->server->url('/redirect-private'));
            self::fail('A redirect must be checked before connecting.');
        } catch (\InvalidArgumentException) {
            self::assertCount(1, $this->server->requests());
        }
    }
}
