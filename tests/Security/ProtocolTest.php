<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;

final class ProtocolTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        Route::any('/api/items', fn () => 'ok');
        Route::get('/disclosure', fn () => response('APP_KEY=example')->header('Content-Type', 'text/plain'));
    }

    public function test_method_size_headers_parameter_count_and_pollution(): void
    {
        config(['security.mode' => 'protect']);
        $this->call('TRACE', '/api/items')->assertForbidden();
        config(['security.limits.body_bytes' => 10]);
        $this->call('POST', '/api/items', [], [], [], ['CONTENT_TYPE' => 'text/plain'], str_repeat('a', 11))->assertForbidden();
        config(['security.limits.headers' => 1]);
        $this->get('/api/items', ['X-A' => 'a', 'X-B' => 'b'])->assertForbidden();
    }

    public function test_path_policies_api_validation_and_exceptions(): void
    {
        config(['security.mode' => 'protect', 'security.policies' => ['/api/*' => ['pagination_max' => 10, 'required_json' => ['name'], 'content_types' => ['application/json']]]]);
        $this->postJson('/api/items', ['name' => 'ok'])->assertOk();
        $this->postJson('/api/items', [])->assertForbidden();
        $this->postJson('/api/items?per_page=100', ['name' => 'ok'])->assertForbidden();
        config(['security.except' => ['/api/*']]);
        $this->post('/api/items')->assertOk();
    }

    public function test_route_monitor_override_and_response_detection(): void
    {
        config(['security.mode' => 'protect', 'security.policies' => ['/.env' => ['mode' => 'monitor']]]);
        $this->get('/.env')->assertNotFound();
        config(['security.response.inspect' => true, 'security.incidents.driver' => 'database']);
        $this->get('/disclosure')->assertOk();
        self::assertSame(1, DB::table('security_incidents')->count());
    }

    public function test_authentication_failures_aggregate_without_blocking_the_response(): void
    {
        config(['security.behaviour.not_found' => 1, 'security.incidents.driver' => 'database']);
        $this->get('/missing')->assertNotFound();
        self::assertSame(1, DB::table('security_incidents')->count());
    }
}
