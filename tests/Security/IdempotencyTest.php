<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\IdempotencyStore;
use DevpuraShalin\Security\Contracts\RequestPolicyResolver;
use DevpuraShalin\Security\Data\IdempotencyClaim;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;

final class IdempotencyTest extends TestCase
{
    private static int $executed = 0;

    protected function defineRoutes($router): void
    {
        self::$executed = 0;
        Route::post('/payments', function () {
            self::$executed++;

            return response('created', 201);
        });
        Route::post('/throws', function () {
            self::$executed++;
            throw new \RuntimeException('host exception');
        });
        Route::post('/fails', function () {
            self::$executed++;

            return response('host failure', 500);
        });
    }

    private function policy(array $settings = []): void
    {
        config(['security.mode' => 'protect', 'security.policies' => ['/*' => ['idempotency' => $settings]]]);
    }

    public function test_completed_duplicate_is_rejected_without_reexecuting_the_host(): void
    {
        $this->policy();
        $this->withHeader('Idempotency-Key', 'fixture-key-1')->postJson('/payments', ['amount' => 5])->assertCreated();
        app('cache')->store('array')->flush();
        $this->postJson('/payments', ['amount' => 5])->assertStatus(409)->assertHeaderMissing('Retry-After');
        self::assertSame(1, self::$executed);
        self::assertSame('completed', DB::table('security_idempotency')->value('state'));
        self::assertSame(201, DB::table('security_idempotency')->value('response_status'));
    }

    public function test_changed_body_under_the_same_key_conflicts_and_separate_credentials_are_isolated(): void
    {
        $this->policy();
        $this->withHeaders(['Idempotency-Key' => 'fixture-key-1', 'Authorization' => 'Bearer credential-one'])->postJson('/payments', ['amount' => 5])->assertCreated();
        $this->postJson('/payments', ['amount' => 6])->assertStatus(422);
        $this->withHeader('Authorization', 'Bearer credential-two')->postJson('/payments', ['amount' => 6])->assertCreated();
        self::assertSame(2, self::$executed);
    }

    public function test_missing_invalid_and_optional_keys_have_explicit_behaviour(): void
    {
        $this->policy();
        $this->postJson('/payments', [])->assertStatus(400);
        $this->withHeader('Idempotency-Key', 'short')->postJson('/payments', [])->assertStatus(400);
        self::assertSame(0, self::$executed);
        self::assertSame(0, DB::table('security_idempotency')->count());
        $this->policy(['required' => false]);
        $this->flushHeaders()->postJson('/payments', [])->assertCreated();
        self::assertSame(1, self::$executed);
    }

    public function test_monitor_does_not_reserve_or_reject_requests(): void
    {
        $this->policy();
        config(['security.mode' => 'monitor']);
        $this->postJson('/payments', [])->assertCreated();
        $this->withHeader('Idempotency-Key', 'fixture-key-1')->postJson('/payments', [])->assertCreated();
        $this->postJson('/payments', [])->assertCreated();
        self::assertSame(3, self::$executed);
        self::assertSame(0, DB::table('security_idempotency')->count());
    }

    public function test_host_exception_retains_claim_and_propagates_without_retrying_work(): void
    {
        $this->policy();
        $this->withoutExceptionHandling();
        try {
            $this->withHeader('Idempotency-Key', 'fixture-key-1')->postJson('/throws', []);
            self::fail('Host exception must propagate.');
        } catch (\RuntimeException $error) {
            self::assertSame('host exception', $error->getMessage());
        }
        $this->postJson('/throws', [])->assertStatus(409);
        self::assertSame(1, self::$executed);
        self::assertSame('pending', DB::table('security_idempotency')->value('state'));
    }

    public function test_server_error_has_uncertain_outcome_and_is_not_automatically_reexecuted(): void
    {
        $this->policy();
        $this->withHeader('Idempotency-Key', 'fixture-key-1')->postJson('/fails', [])->assertStatus(500);
        $this->postJson('/fails', [])->assertStatus(409);
        self::assertSame(1, self::$executed);
        self::assertSame('uncertain', DB::table('security_idempotency')->value('state'));
    }

    public function test_store_capacity_and_expiration_are_atomic_and_bounded(): void
    {
        config(['security.api.idempotency.max_records' => 1]);
        $store = app(IdempotencyStore::class);
        $first = $store->claim(str_repeat('a', 64), str_repeat('b', 64), 60);
        self::assertSame('owned', $first->state);
        self::assertSame('pending', $store->claim(str_repeat('a', 64), str_repeat('b', 64), 60)->state);
        try {
            $store->claim(str_repeat('c', 64), str_repeat('d', 64), 60);
            self::fail('Capacity must reject new keys.');
        } catch (ControlUnavailable $error) {
            self::assertSame('idempotency', $error->control);
        }
        $store->finish($first, 201);
        DB::table('security_idempotency')->update(['expires' => 0]);
        self::assertSame(1, $store->prune());
        self::assertSame(0, DB::table('security_idempotency_capacity')->value('records'));
        self::assertSame('owned', $store->claim(str_repeat('c', 64), str_repeat('d', 64), 60)->state);
    }

    public function test_unresolved_claims_require_reconciliation_and_old_owners_cannot_complete_a_replacement(): void
    {
        $store = app(IdempotencyStore::class);
        $first = $store->claim(str_repeat('a', 64), str_repeat('b', 64), 60);
        DB::table('security_idempotency')->update(['expires' => 0]);
        self::assertSame('pending', $store->claim(str_repeat('a', 64), str_repeat('b', 64), 60)->state);
        self::assertSame(0, $store->prune());
        $store->resolve($first->id, 201, 'authorized-fixture-operator');
        self::assertSame(1, DB::table('security_audit_logs')->where('action', 'idempotency.resolve')->count());
        DB::table('security_idempotency')->update(['expires' => 0]);
        $second = $store->claim(str_repeat('a', 64), str_repeat('b', 64), 60);
        self::assertNotSame($first->owner, $second->owner);
        try {
            $store->finish($first, 201);
            self::fail('The replaced owner cannot finish.');
        } catch (ControlUnavailable) {
            self::assertSame('pending', DB::table('security_idempotency')->value('state'));
        }
        $store->finish($second, 201);
        $store->finish($second, 201);
        self::assertSame('completed', DB::table('security_idempotency')->value('state'));
    }

    public function test_durable_records_never_contain_keys_credentials_or_bodies(): void
    {
        $this->policy();
        $this->withHeaders(['Idempotency-Key' => 'private-idempotency-key', 'Authorization' => 'Bearer private-credential'])->postJson('/payments', ['password' => 'private-password', 'email' => 'private@example.test'])->assertCreated();
        $stored = DB::table('security_idempotency')->get()->toJson();
        foreach (['private-idempotency-key', 'private-credential', 'private-password', 'private@example.test', 'created'] as $secret) {
            self::assertStringNotContainsString($secret, $stored);
        }
    }

    public function test_invalid_policy_or_unavailable_store_cannot_allow_a_protected_operation(): void
    {
        $this->policy(['seconds' => 1]);
        $this->withHeader('Idempotency-Key', 'fixture-key-1')->postJson('/payments', [])->assertStatus(503);
        $this->policy();
        Schema::drop('security_idempotency');
        $this->postJson('/payments', [])->assertStatus(503);
        self::assertSame(0, self::$executed);
    }

    public function test_resolution_and_prune_commands_validate_and_audit_operator_actions(): void
    {
        $claim = app(IdempotencyStore::class)->claim(str_repeat('a', 64), str_repeat('b', 64), 60);
        $this->artisan('security:idempotency-resolve', ['value' => 'invalid', '--force' => true])->assertExitCode(2);
        $this->artisan('security:idempotency-resolve', ['value' => $claim->id])->expectsConfirmation('Confirm idempotency-resolve?', false)->assertExitCode(1);
        $this->artisan('security:idempotency-resolve', ['value' => $claim->id, '--status' => 201, '--force' => true])->assertExitCode(0);
        self::assertSame(1, DB::table('security_audit_logs')->where('action', 'idempotency.resolve')->count());
        DB::table('security_idempotency')->update(['expires' => 0]);
        $this->artisan('security:idempotency-prune', ['--json' => true])->assertExitCode(0);
        self::assertSame(0, DB::table('security_idempotency')->count());
    }

    public function test_failed_reconciliation_audit_rolls_back_receipt_and_owner_changes(): void
    {
        $store = app(IdempotencyStore::class);
        $claim = $store->claim(str_repeat('a', 64), str_repeat('b', 64), 60);
        Schema::drop('security_audit_logs');
        try {
            $store->resolve($claim->id, 201, 'fixture-operator');
            self::fail('Reconciliation needs its audit record.');
        } catch (ControlUnavailable) {
            self::assertSame('pending', DB::table('security_idempotency')->value('state'));
            self::assertSame($claim->owner, DB::table('security_idempotency')->value('owner'));
        }
    }

    public function test_completion_outage_preserves_the_real_response_and_pending_duplicate_guard(): void
    {
        $this->policy();
        $real = app(IdempotencyStore::class);
        app()->instance(IdempotencyStore::class, new class($real) implements IdempotencyStore
        {
            public function __construct(private IdempotencyStore $real) {}

            public function claim(string $id, string $requestHash, int $seconds): IdempotencyClaim
            {
                return $this->real->claim($id, $requestHash, $seconds);
            }

            public function finish(IdempotencyClaim $claim, int $responseStatus): void
            {
                throw new \RuntimeException('Simulated completion outage');
            }

            public function resolve(string $id, int $responseStatus, string $actor): void
            {
                $this->real->resolve($id, $responseStatus, $actor);
            }

            public function prune(int $maximum = 1000): int
            {
                return $this->real->prune($maximum);
            }
        });
        $this->withHeader('Idempotency-Key', 'fixture-key-1')->postJson('/payments', [])->assertCreated();
        $this->postJson('/payments', [])->assertStatus(409)->assertHeader('Retry-After', '60');
        self::assertSame(1, self::$executed);
        self::assertSame('pending', DB::table('security_idempotency')->value('state'));
    }

    public function test_multipart_payload_is_not_misrepresented_as_an_empty_body_hash(): void
    {
        $this->policy();
        $this->withHeader('Idempotency-Key', 'fixture-key-1')->call('POST', '/payments', [], [], [], ['CONTENT_TYPE' => 'multipart/form-data; boundary=fixture', 'HTTP_IDEMPOTENCY_KEY' => 'fixture-key-1'], 'fixture')->assertStatus(415);
        self::assertSame(0, self::$executed);
        self::assertSame(0, DB::table('security_idempotency')->count());
    }

    public function test_global_idempotency_requirement_and_retention_survive_tenant_policy(): void
    {
        $this->policy(['required' => true, 'seconds' => 86400]);
        app()->bind(RequestPolicyResolver::class, fn () => new class implements RequestPolicyResolver
        {
            public function resolve(RequestContext $context): array
            {
                return ['idempotency' => ['required' => false, 'seconds' => 60]];
            }
        });
        $this->postJson('/payments', [])->assertStatus(400);
        $this->withHeader('Idempotency-Key', 'fixture-key-1')->postJson('/payments', [])->assertCreated();
        self::assertGreaterThan(time() + 86000, DB::table('security_idempotency')->value('expires'));
    }

    public function test_enclosing_host_transaction_cannot_make_a_claim_falsely_durable(): void
    {
        $store = app(IdempotencyStore::class);
        DB::beginTransaction();
        try {
            $store->claim(str_repeat('a', 64), str_repeat('b', 64), 60);
            self::fail('A dedicated ledger connection is required inside a host transaction.');
        } catch (ControlUnavailable $error) {
            self::assertStringContainsString('autonomous ledger', $error->getPrevious()->getMessage());
            self::assertSame(0, DB::table('security_idempotency')->count());
        } finally {
            DB::rollBack();
        }
    }

    public function test_trailing_slash_cannot_bypass_an_exact_mutation_policy(): void
    {
        config(['security.mode' => 'protect', 'security.policies' => ['/payments' => ['idempotency' => []]]]);
        $this->postJson('/payments/', [])->assertStatus(400);
        self::assertSame(0, self::$executed);
    }
}
