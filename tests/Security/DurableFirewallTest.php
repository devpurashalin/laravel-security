<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\FirewallStore;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Firewall\Firewall;
use DevpuraShalin\Security\Services\State;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\Repository;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;

final class DurableFirewallTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        Route::get('/healthy', fn () => 'healthy');
    }

    public function test_permanent_restrictions_and_trust_survive_total_cache_eviction(): void
    {
        $firewall = app(Firewall::class);
        $firewall->block('ip', '192.0.2.1', 0, null, 'confirmed incident', 'incident-1', 'operator-1');
        $firewall->trust('198.51.100.1', true);
        app(State::class)->cache()->flush();
        self::assertTrue((new Firewall(new State))->restricted('ip', '192.0.2.1'));
        self::assertTrue($firewall->trusted('198.51.100.1'));
        self::assertSame('confirmed incident', $firewall->entries()[0]['reason']);
        self::assertSame('incident-1', $firewall->entries()[0]['incident']);
        self::assertSame(2, DB::table('security_audit_logs')->count());
    }

    public function test_warm_reads_do_not_query_the_database(): void
    {
        $firewall = app(Firewall::class);
        $firewall->block('ip', '192.0.2.1', 30);
        DB::enableQueryLog();
        DB::flushQueryLog();
        try {
            self::assertTrue($firewall->restricted('ip', '192.0.2.1'));
            self::assertFalse($firewall->restricted('user', 'unknown', 'tenant'));
            self::assertFalse($firewall->trusted('198.51.100.1'));
            self::assertSame([], DB::getQueryLog());
        } finally {
            DB::disableQueryLog();
        }
    }

    public function test_encrypted_storage_and_cache_never_contain_raw_token_or_session_values(): void
    {
        $firewall = app(Firewall::class);
        $firewall->block('token', 'private-token-credential', 120, 'tenant-a');
        $firewall->block('session', 'private-session-credential', 120, 'tenant-a');
        $database = DB::table('security_firewall_rules')->get()->toJson();
        $snapshot = json_encode(app(FirewallStore::class)->snapshot());
        foreach ([$database, $snapshot, DB::table('security_audit_logs')->get()->toJson()] as $serialized) {
            self::assertStringNotContainsString('private-token-credential', $serialized);
            self::assertStringNotContainsString('private-session-credential', $serialized);
        }
        self::assertTrue($firewall->restricted('session', 'private-session-credential', 'tenant-a'));
        self::assertFalse($firewall->restricted('session', 'private-session-credential', 'tenant-b'));
    }

    public function test_global_denies_outrank_trust_and_tenant_scope(): void
    {
        config(['security.mode' => 'protect']);
        $firewall = app(Firewall::class);
        $firewall->trust('127.0.0.1', true, 'tenant-a');
        $firewall->block('ip', '127.0.0.1', 0);
        self::assertTrue($firewall->restricted('ip', '127.0.0.1', 'tenant-a'));
        $this->get('/healthy')->assertForbidden();
    }

    public function test_network_rules_are_canonical_scoped_and_support_ipv6(): void
    {
        $firewall = app(Firewall::class);
        $firewall->block('ip', '192.0.2.75/24', 90, 'tenant-a');
        $firewall->block('ip', '2001:0db8:1234::abcd/48', 90);
        self::assertTrue($firewall->restricted('ip', '192.0.2.1', 'tenant-a'));
        self::assertFalse($firewall->restricted('ip', '192.0.2.1', 'tenant-b'));
        self::assertTrue($firewall->restricted('ip', '2001:db8:1234::ffff', 'tenant-b'));
        self::assertFalse($firewall->restricted('ip', '2001:db8:1235::1'));
        $firewall->unblock('ip', '192.0.2.0/24', 'tenant-a');
        self::assertFalse($firewall->restricted('ip', '192.0.2.1', 'tenant-a'));
    }

    public function test_null_and_empty_tenant_scopes_are_distinct(): void
    {
        $firewall = app(Firewall::class);
        $firewall->block('user', 'user-1', 90, '');
        self::assertTrue($firewall->restricted('user', 'user-1', ''));
        self::assertFalse($firewall->restricted('user', 'user-1', null));
        self::assertFalse($firewall->restricted('user', 'user-1', 'other'));
        $firewall->block('user', 'user-2', 90, null);
        self::assertTrue($firewall->restricted('user', 'user-2', 'other'));
    }

    public function test_expiration_applies_to_warm_and_rebuilt_snapshots(): void
    {
        $firewall = app(Firewall::class);
        $firewall->block('ip', '192.0.2.1', 10);
        $this->travel(11)->seconds();
        try {
            self::assertFalse($firewall->restricted('ip', '192.0.2.1'));
            self::assertSame([], $firewall->entries());
            app(State::class)->cache()->flush();
            self::assertFalse($firewall->restricted('ip', '192.0.2.1'));
        } finally {
            $this->travelBack();
        }
    }

    public function test_barrier_forces_authoritative_recovery_after_interrupted_publication(): void
    {
        $firewall = app(Firewall::class);
        $firewall->block('ip', '192.0.2.1', 0);
        $state = app(State::class);
        $state->cache()->forever($state->key('firewall:v2:snapshot'), ['revision' => 0, 'rules' => []]);
        $state->cache()->forever($state->key('firewall:v2:refreshing'), true);
        self::assertTrue($firewall->restricted('ip', '192.0.2.1'));
        self::assertFalse($state->read($state->key('firewall:v2:refreshing'), false));
    }

    public function test_cache_failure_does_not_delete_authoritative_restrictions(): void
    {
        $firewall = app(Firewall::class);
        $firewall->block('ip', '192.0.2.1', 0);
        config(['security.cache_store' => 'missing']);
        try {
            $firewall->unblock('ip', '192.0.2.1');
            self::fail('Missing cache must not report success.');
        } catch (ControlUnavailable $error) {
            self::assertSame('firewall', $error->control);
            self::assertSame(1, DB::table('security_firewall_rules')->count());
        }
    }

    public function test_removal_cannot_resurrect_after_eviction(): void
    {
        $firewall = app(Firewall::class);
        $firewall->block('ip', '192.0.2.1', 0);
        $firewall->unblock('ip', '192.0.2.1');
        app(State::class)->cache()->flush();
        self::assertFalse($firewall->restricted('ip', '192.0.2.1'));
        self::assertSame([], $firewall->entries());
    }

    public function test_legacy_permanent_cache_entries_are_imported_once(): void
    {
        $state = app(State::class);
        $state->cache()->forever($state->key('firewall:index'), [['type' => 'ip', 'identity' => '192.0.2.1', 'tenant' => null, 'expires' => 0]]);
        $firewall = app(Firewall::class);
        self::assertTrue($firewall->restricted('ip', '192.0.2.1'));
        $firewall->unblock('ip', '192.0.2.1');
        $state->cache()->forget($state->key('firewall:v2:snapshot'));
        self::assertFalse($firewall->restricted('ip', '192.0.2.1'));
        self::assertSame(1, DB::table('security_audit_logs')->where('action', 'firewall.legacy_import')->count());
    }

    public function test_legacy_trust_is_promoted_and_can_be_revoked(): void
    {
        $state = app(State::class);
        $state->cache()->forever($state->key('trust:192.0.2.1'), true);
        $firewall = app(Firewall::class);
        self::assertTrue($firewall->trusted('192.0.2.1'));
        $firewall->trust('192.0.2.1', false);
        $state->cache()->flush();
        self::assertFalse($firewall->trusted('192.0.2.1'));
    }

    public function test_invalid_network_prefix_is_rejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        app(Firewall::class)->block('ip', '192.0.2.0/33', 0);
    }

    public function test_unblock_also_validates_identity_type(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        app(Firewall::class)->unblock('unknown', 'identity');
    }

    public function test_audit_failure_rolls_back_the_restriction_and_rebuilds_safely(): void
    {
        app(FirewallStore::class)->snapshot();
        Schema::drop('security_audit_logs');
        try {
            app(Firewall::class)->block('ip', '192.0.2.1', 0);
            self::fail('A missing audit table must reject the mutation.');
        } catch (ControlUnavailable $error) {
            self::assertSame('firewall', $error->control);
            self::assertSame(0, DB::table('security_firewall_rules')->count());
            self::assertFalse(app(Firewall::class)->restricted('ip', '192.0.2.1'));
        }
    }

    public function test_cache_publication_failure_rolls_back_management(): void
    {
        app('cache')->extend('reject_writes', fn () => new Repository(new class extends ArrayStore
        {
            public function forever($key, $value)
            {
                return false;
            }
        }));
        config(['cache.stores.reject_writes' => ['driver' => 'reject_writes'], 'security.cache_store' => 'reject_writes']);
        try {
            app(Firewall::class)->block('ip', '192.0.2.1', 0);
            self::fail('A rejected cache invalidation cannot report success.');
        } catch (ControlUnavailable $error) {
            self::assertSame('firewall', $error->control);
            self::assertSame(0, DB::table('security_firewall_rules')->count());
        }
    }

    public function test_missing_authoritative_database_fails_closed_in_protect(): void
    {
        config(['security.mode' => 'protect']);
        Schema::drop('security_firewall_rules');
        $this->get('/healthy')->assertStatus(503);
        $this->get('/.env')->assertForbidden();
    }

    public function test_tenant_trust_never_overrides_a_global_configured_deny(): void
    {
        config(['security.mode' => 'protect', 'security.firewall.blocked' => ['127.0.0.0/8'], 'security.firewall.trusted' => ['127.0.0.1']]);
        $this->get('/healthy')->assertForbidden();
    }

    public function test_corrupt_encrypted_network_rule_fails_closed(): void
    {
        $firewall = app(Firewall::class);
        $firewall->block('ip', '192.0.2.0/24', 0);
        DB::table('security_firewall_rules')->update(['encrypted' => 'corrupt']);
        app(State::class)->cache()->flush();
        $this->expectException(ControlUnavailable::class);
        $firewall->restricted('ip', '192.0.2.1');
    }

    public function test_invalid_legacy_index_is_not_silently_discarded(): void
    {
        $state = app(State::class);
        $state->cache()->forever($state->key('firewall:index'), [['type' => 'invalid']]);
        $this->expectException(ControlUnavailable::class);
        app(Firewall::class)->restricted('ip', '192.0.2.1');
    }

    public function test_audit_retains_encrypted_before_and_after_state_for_removed_rules(): void
    {
        $firewall = app(Firewall::class);
        $firewall->block('user', 'user-1', 0, 'tenant-a', 'approved reason', 'incident-1', 'operator-1');
        $firewall->unblock('user', 'user-1', 'tenant-a', 'operator-2');
        $entries = DB::table('security_audit_logs')->orderBy('id')->get();
        $created = json_decode($entries[0]->details, true, 32, JSON_THROW_ON_ERROR);
        $removed = json_decode($entries[1]->details, true, 32, JSON_THROW_ON_ERROR);
        self::assertNull($created['before']);
        self::assertNull($removed['after']);
        $before = json_decode(Crypt::decryptString($removed['before']), true, 32, JSON_THROW_ON_ERROR);
        self::assertSame('user-1', $before['identity']);
        self::assertSame('tenant-a', $before['tenant']);
        self::assertSame('approved reason', $before['reason']);
        self::assertSame('operator-2', $entries[1]->actor);
    }
}
