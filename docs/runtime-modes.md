# Durable operating modes

`State::mode()` and `State::setMode($mode)` remain available. Runtime overrides now use database authority through `RuntimeModeStore`. Cache eviction no longer restores a weaker configured mode. Run the additive runtime-mode migration before deploying the new workers. The default configured mode remains Monitor; an explicit override may be Disabled, Monitor, Protect or Strict. A null override follows the validated current configuration.

## Operations and authorization

```sh
php artisan security:mode --json
php artisan security:mode protect --revision=0 --force --json
php artisan security:mode-history --json
php artisan security:mode-reset --force --json
```

Read the current revision before supplying `--revision`; a stale compare-and-set returns a failure without changing mode/history. Omitting revision preserves the original administrative last-committed-update API. Reverting to a previous mode creates a new increasing revision. `security:enable` and `security:disable` use the same durable operation. `security:mode-reset` explicitly returns to configuration. The approved legacy `security:cache-clear` command retains that reset behavior and now audits it; it is **not** a routine harmless shared-cache flush. All mutations require the existing confirmation or explicit `--force`.

The DI contract exposes `snapshot()`, `change($mode, $actor, $expectedRevision)` and bounded `history($limit)`. These are trusted administrative APIs. Host controllers must authorize the actor and tenant/global scope before invoking them; supplying a string actor is not authorization. Actor identifiers are keyed fingerprints in persisted history/audits. General audit access/retention remains host-controlled. The last 250 mode versions are retained per application namespace; audit records are written atomically with each mode change. An audit failure rolls back the mutation. No request-provided identity selects the namespace.

## Cache and failure semantics

Snapshots are application/prefix scoped, authenticated with the privacy key and expire after five seconds both in cache and inside the authenticated envelope. Altered values, invalid modes, foreign scopes and clock rollback are control failures. Replaying an expired signed value with a new cache TTL triggers authoritative reconstruction. Local clocks must be synchronized across workers. Rotating the privacy key requires invalidating old snapshots; an old-key envelope fails closed.

Warm valid mode reads do not query the database. Cold, expired, evicted or refreshing snapshots require a database lookup and publication under the authoritative row lock. This introduces bounded periodic metadata reads, and is not a claim of zero database queries during every clean request. Snapshot publication cannot overwrite a newer committed mode after losing a cache lock; database locking supplies serialization. Updates invalidate before commit and readers reconstruct committed state. An in-flight request may retain the previously valid snapshot; propagation is bounded by its five-second signed lifetime under synchronized clocks. Cache consistency is not linearizable across a partition.

Unknown mode authority fails closed with 503 even when the general optional-control failure setting is `open`. An unavailable cache is not treated as evidence that no runtime override exists. Explicit global path exceptions remain application-owned. `SECURITY_EMERGENCY_DISABLE=true` retains Monitor inspection/incident visibility while disabling enforcement; rebuild configuration cache and restart long-lived workers when changing deployment configuration. `security.enabled=false` bypasses the package entirely. These explicit emergency mechanisms remain usable during mode-store outages.

## Connections and upgrade

Set `security.runtime.connection` to a fixed central/autonomous Laravel database connection when host transactions or tenant middleware change the default connection. The store rejects an enclosing transaction on its selected authority connection, preventing uncommitted administrative mode publication or rollback of an apparently successful change. A warm snapshot can still be read during host work. Migrate the selected central database; ordinary package migrations use Laravel's selected migration connection. A fixed shared connection and stable application/prefix namespace must be consistent across instances.

The first authoritative bootstrap imports an existing valid cache-only mode override and audits that import. Existing installations must already use a distinct prefix per application, as required by the previous configuration guide: old unscoped cache entries cannot establish ownership in a previously shared namespace. Stop old workers before upgrading, migrate, warm/inspect the new revision and restart all instances. Mixed old cache-only writers and new durable writers are unsupported. Once initialized, the database record wins over legacy cache state. Do not drop the new tables during a routine application rollback; that destroys authority/history. Review a coordinated migration rollback separately.

This subsystem persists operating modes only. Versioned detector rules, tenant policy management, full application isolation of other stores and remote-policy activation remain separate implementation requirements. Controlled concurrency/eviction/autonomous-connection fixtures and fresh-host enforcement evidence are recorded in FINAL_PROGRESS.md; no distributed throughput or production certification is implied.
