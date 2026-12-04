<?php

namespace DevpuraShalin\Security\Tests\Feature;

use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;

final class MiddlewareTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        Route::any('/hello', fn () => response('ok')->header('X-Frame-Options', 'DENY'));
        Route::get('/.env', fn () => 'host route');
        Route::post('/api/test', fn () => 'ok');
    }

    public function test_monitor_default_and_existing_headers(): void
    {
        $this->get('/.env')->assertOk();
        $this->get('/hello')->assertHeader('X-Frame-Options', 'DENY')->assertHeader('X-Content-Type-Options', 'nosniff');
    }

    public function test_protect_blocks_sensitive_resources_even_undefined(): void
    {
        config(['security.mode' => 'protect']);
        $this->get('/.env')->assertForbidden();
        $this->get('/.git/config')->assertForbidden();
        $this->get('/hello')->assertOk();
    }

    public function test_disabled_bypasses_inspection(): void
    {
        config(['security.enabled' => false, 'security.mode' => 'protect']);
        $this->get('/.env')->assertOk();
    }

    public function test_rate_limit_is_enforced_only_in_protect(): void
    {
        config(['security.mode' => 'protect', 'security.rate.attempts' => 1]);
        $this->get('/hello')->assertOk();
        $this->get('/hello')->assertStatus(429)->assertHeader('Retry-After');
    }

    public function test_malformed_json_detected(): void
    {
        config(['security.mode' => 'protect']);
        $this->call('POST', '/api/test', [], [], [], ['CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => 3], '{no')->assertStatus(429);
    }

    public function test_database_incidents_are_deduplicated_and_private(): void
    {
        config(['security.incidents.driver' => 'database']);
        $this->get('/.env?password=ultrasecret');
        $this->get('/.env?password=ultrasecret');
        self::assertSame(1, DB::table('security_incidents')->count());
        $row = DB::table('security_incidents')->first();
        self::assertSame(2, (int) $row->occurrences);
        self::assertStringNotContainsString('ultrasecret', $row->payload);
        self::assertStringNotContainsString('127.0.0.1', $row->payload);
    }

    public function test_status_and_mode_commands(): void
    {
        $this->artisan('security:status')->assertExitCode(0);
        $this->artisan('security:mode', ['value' => 'protect', '--force' => true])->assertExitCode(0);
        $this->artisan('security:mode', ['value' => 'invalid', '--force' => true])->assertExitCode(1);
    }

    public function test_firewall_commands_validate_input(): void
    {
        $this->artisan('security:block', ['value' => 'invalid', '--force' => true])->assertExitCode(2);
        $this->artisan('security:block', ['value' => '127.0.0.1', '--force' => true])->assertExitCode(0);
        config(['security.mode' => 'protect']);
        $this->get('/hello')->assertForbidden();
        $this->artisan('security:unblock', ['value' => '127.0.0.1', '--force' => true])->assertExitCode(0);
        $this->get('/hello')->assertOk();
    }
}
