<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\Clock;
use DevpuraShalin\Security\Contracts\RuntimeModeStore;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Services\DatabaseRuntimeModeStore;
use DevpuraShalin\Security\Services\State;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;

final class RuntimeModeTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        Route::get('/healthy', fn () => 'healthy');
    }

    public function test_enforcement_override_survives_complete_cache_eviction_and_new_store_instances(): void
    {
        $state = app(State::class);
        $state->setMode('protect');
        self::assertSame('monitor', config('security.mode'));
        $state->cache()->flush();
        self::assertSame('protect', app(State::class)->mode());
        $this->get('/.env')->assertForbidden();
        $state->cache()->flush();
        self::assertSame('protect', app(RuntimeModeStore::class)->snapshot()['mode']);
    }

    public function test_warm_mode_reads_do_not_query_the_database(): void
    {
        $state = app(State::class);
        $state->setMode('strict');
        self::assertSame('strict', $state->mode());
        $db = DB::connection();
        $db->enableQueryLog();
        $db->flushQueryLog();
        try {
            for ($i = 0; $i < 10; $i++) {
                self::assertSame('strict', $state->mode());
            }
            self::assertSame([], $db->getQueryLog());
        } finally {
            $db->disableQueryLog();
        }
    }

    public function test_application_and_prefix_scopes_cannot_select_each_others_mode_or_history(): void
    {
        config(['security.application' => 'first']);
        $store = app(RuntimeModeStore::class);
        $first = $store->change('strict', 'operator-a');
        config(['security.application' => 'second']);
        self::assertNull($store->snapshot()['mode']);
        self::assertSame([], $store->history());
        $second = $store->change('disabled', 'operator-b');
        self::assertNotSame($first['scope'], $second['scope']);
        config(['security.application' => 'first']);
        self::assertSame('strict', $store->snapshot()['mode']);
        self::assertCount(1, $store->history());
        config(['security.prefix' => 'another-prefix:']);
        self::assertNull($store->snapshot()['mode']);
    }

    public function test_stale_administrative_revision_cannot_overwrite_a_newer_decision(): void
    {
        $store = app(RuntimeModeStore::class);
        $initial = $store->snapshot();
        $new = $store->change('protect', 'administrator', $initial['revision']);
        try {
            $store->change('disabled', 'stale-administrator', $initial['revision']);
            self::fail('A stale administrator overwrote a newer mode.');
        } catch (ControlUnavailable $error) {
            self::assertInstanceOf(\LogicException::class, $error->getPrevious());
        }
        self::assertSame($new, $store->snapshot());
        self::assertCount(1, $store->history());
        $restored = $store->change(null, 'administrator', $new['revision']);
        self::assertGreaterThan($new['revision'], $restored['revision']);
        self::assertSame('monitor', app(State::class)->mode());
        self::assertSame(2, DB::table('security_audit_logs')->where('action', 'runtime.mode')->count());
        self::assertStringNotContainsString('administrator', json_encode($store->history()));
    }

    public function test_corrupt_snapshot_cannot_fall_back_to_configured_monitor(): void
    {
        $store = app(DatabaseRuntimeModeStore::class);
        $store->snapshot();
        app(State::class)->cache()->put($store->cacheKey(), ['mode' => 'monitor'], 60);
        $this->get('/healthy')->assertStatus(503);
    }

    public function test_valid_looking_mode_tampering_cannot_replace_the_authenticated_snapshot(): void
    {
        $store = app(DatabaseRuntimeModeStore::class);
        $store->change('protect', 'operator');
        $store->snapshot();
        $cache = app(State::class)->cache();
        $envelope = $cache->get($store->cacheKey());
        $envelope['snapshot']['mode'] = 'monitor';
        $cache->put($store->cacheKey(), $envelope, 60);
        $this->get('/healthy')->assertStatus(503);
    }

    public function test_replaying_an_expired_signed_mode_cannot_extend_its_cache_lifetime(): void
    {
        $clock = new class implements Clock
        {
            public int $now = 2000;

            public function timestamp(): int
            {
                return $this->now;
            }
        };
        $this->app->instance(Clock::class, $clock);
        $store = app(DatabaseRuntimeModeStore::class);
        $old = $store->snapshot();
        $cache = app(State::class)->cache();
        $envelope = $cache->get($store->cacheKey());
        $current = $store->change('protect', 'operator', $old['revision']);
        $store->snapshot(); // Finish normal publication; replay only the old value.
        $clock->now += 6;
        $cache->put($store->cacheKey(), $envelope, 3600);
        self::assertSame($current, $store->snapshot());
        $clock->now -= 100;
        $this->expectException(ControlUnavailable::class);
        $store->snapshot();
    }

    public function test_unavailable_mode_cache_fails_closed_even_with_general_fail_open_policy(): void
    {
        app(State::class)->setMode('protect');
        config(['security.cache_store' => 'missing-store', 'security.failure' => 'open']);
        $this->get('/healthy')->assertStatus(503);
        config(['security.emergency_disable' => true]);
        $this->get('/healthy')->assertOk();
    }

    public function test_missing_authority_after_cache_loss_fails_closed(): void
    {
        $state = app(State::class);
        $state->setMode('protect');
        $state->cache()->flush();
        config(['security.runtime.connection' => 'missing-runtime-connection']);
        $this->get('/healthy')->assertStatus(503);
        config(['security.enabled' => false]);
        $this->get('/healthy')->assertOk();
    }

    public function test_audit_failure_rolls_back_mode_and_revision(): void
    {
        $store = app(RuntimeModeStore::class);
        $before = $store->change('protect', 'operator');
        Schema::rename('security_audit_logs', 'security_mode_saved_audit');
        try {
            try {
                $store->change('disabled', 'operator', $before['revision']);
                self::fail('Mode mutation survived a failed audit.');
            } catch (ControlUnavailable) {
                self::assertSame($before, $store->snapshot());
                self::assertCount(1, $store->history());
            }
        } finally {
            Schema::rename('security_mode_saved_audit', 'security_audit_logs');
        }
    }

    public function test_mode_mutations_cannot_publish_enclosing_host_transaction_state(): void
    {
        $store = app(RuntimeModeStore::class);
        $before = $store->change('protect', 'operator');
        DB::beginTransaction();
        try {
            $this->expectException(ControlUnavailable::class);
            $store->change('disabled', 'operator');
        } finally {
            DB::rollBack();
            self::assertSame($before, $store->snapshot());
        }
    }

    public function test_legacy_override_is_imported_and_survives_cache_loss(): void
    {
        $state = app(State::class);
        $state->cache()->forever($state->key('mode'), 'strict');
        self::assertSame('strict', $state->mode());
        $state->cache()->flush();
        self::assertSame('strict', $state->mode());
        self::assertSame(1, DB::table('security_audit_logs')->where('action', 'runtime.mode_import')->count());
        self::assertCount(1, app(RuntimeModeStore::class)->history());
        config(['security.mode' => 'disabled']);
        self::assertSame('strict', $state->mode());
    }

    public function test_no_override_continues_to_follow_validated_configuration(): void
    {
        $state = app(State::class);
        self::assertSame('monitor', $state->mode());
        config(['security.mode' => 'protect']);
        self::assertSame('protect', $state->mode());
        config(['security.mode' => 'invalid']);
        $this->expectException(ControlUnavailable::class);
        $state->mode();
    }

    public function test_version_history_is_bounded_without_resetting_monotonic_revisions(): void
    {
        $store = app(RuntimeModeStore::class);
        for ($i = 0; $i < 252; $i++) {
            $store->change($i % 2 === 0 ? 'protect' : 'monitor', 'operator', $i);
        }
        $history = $store->history(250);
        self::assertCount(250, $history);
        self::assertSame(252, (int) $history[0]['revision']);
        self::assertSame(3, (int) $history[249]['revision']);
        self::assertSame(252, $store->snapshot()['revision']);
    }
}
