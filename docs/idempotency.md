# Durable idempotency and duplicate requests

Enable only on mutation endpoints that need duplicate protection:

```php
'policies' => [
    '/api/payments' => ['idempotency' => ['required' => true, 'seconds' => 86400]],
],
```

Apply migration `2026_12_05_000003_create_security_idempotency.php`. In Protect/Strict the authenticated phase claims a valid `Idempotency-Key` before invoking the controller. The key must contain 8–128 visible ASCII bytes. An optional key policy (`required: false`) bypasses storage when no key is supplied. Monitor validates/report-observes a missing or malformed key but neither reserves nor rejects work. Disabled mode skips enforcement. GET/HEAD/OPTIONS policies are configuration errors; apply policies to mutation-only paths.

Scope includes application, verified tenant, effective user/token/session/IP fingerprint, method and canonical path. The keyed request hash covers method, path, query, content type and bounded body bytes. Different serialization or query ordering is conservatively considered a different request. Query inspection is limited to 16 KiB; body hashing respects the global body ceiling. Streams are rewound for the host. Multipart/file-bearing requests return 415 when this policy is enforced because PHP may consume those raw bytes before middleware. Use an application-owned operation identifier and the SDK with verified file fingerprints for upload transactions. Raw keys, credentials, request/response bodies and tenant identifiers are not stored in these records. Outcomes store only an HTTP status.

A completed or pending duplicate returns 409; a changed request under the same key returns 422; a missing/malformed required key returns 400. No duplicate is represented as an independently executed success. There is no cached response replay: clients must reconcile an already completed operation using the application's authorized business resource/status API. Only pending/uncertain responses carry retry advice. Existing Laravel authentication and authorization still run before ownership is claimed.

`Contracts\IdempotencyStore` exposes claim, owner-checked finish, bounded prune and explicit administrative resolve. SDK callers must supply keyed fingerprints, never raw secrets. Owner tokens are random, request-local claim capabilities. Completion retries for the same owner/outcome are idempotent. An old owner cannot complete a replacement. A database transaction locks a capacity row before mutation, so all application instances using that database share ownership and admission. Time comes from that database, avoiding differences between application host clocks. MySQL, PostgreSQL and SQLite use their native epoch functions. The store pins its selected database connection for the claim lifecycle. Configure `api.idempotency.connection` with an autonomous named ledger connection when the host opens an enclosing transaction or switches tenant connections. That connection must have the package migrations. A claim inside an existing transaction on its ledger connection fails closed: it must not be advertised as durable while a host rollback could remove it. No shared Redis cache state is required; cache eviction cannot remove claims.

Storage is bounded by `api.idempotency.max_records` (default 100,000, maximum 1,000,000). Claims prune up to 100 expired completed records; `security:idempotency-prune` removes up to 1,000 per invocation. Scheduling is opt-in through the host scheduler. Expiration retention is 60 seconds–7 days, measured from claim creation. Capacity exhaustion or a required database failure returns 503; no existing claim is evicted to admit another key. This durable transactional control incurs database work only on configured idempotent operations. Its serialized admission throughput requires separate HTTP load qualification.

A host exception leaves the claim pending. A returned server error marks it uncertain. These states **never expire or disappear automatically**, even after their review deadline: a worker could still be executing or have committed before crashing. Pruning removes completed records only. A completion failure preserves the real host response and logs an operational error; the durable pending claim continues preventing another execution. Unresolved claims consume capacity and require operational review.

After confirming the business outcome and stopping/reconciling the original worker, an authorized operator can run:

```sh
php artisan security:idempotency-resolve CLAIM_FINGERPRINT --status=201 --force
```

Without `--force` this asks for confirmation. Resolution atomically records an audit entry, rotates ownership and retains a completed receipt for seven days. It never executes business work. The SDK equivalent requires host authorization; these public service contracts do not grant authorization themselves. CLI authorization follows access to the host deployment. Never resolve an active operation merely to clear capacity.

An HTTP middleware cannot guarantee exactly-once financial/business side effects across every crash. A host requiring that guarantee must also place its business operation and an application-owned unique operation identifier in an appropriate database transaction, and reconcile external providers. Choose retention to cover the application's retry horizon. Changing identity or using a new key represents a new operation; authentication, authorization and domain constraints remain necessary. Shared-database tenancy is covered by keyed scopes; separate-database tenancy needs explicit central storage/integration qualification. No multi-database certification is claimed here.

CI runs competing claim/capacity workers on both real database engines in the required database jobs; those infrastructure fixtures are excluded from the SQLite coverage job and remain mandatory in their dedicated jobs. See FINAL_PROGRESS.md for actual results rather than treating the presence of a test as passing evidence.
