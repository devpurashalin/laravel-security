<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\Clock;
use DevpuraShalin\Security\Contracts\RuntimeModeStore;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Database\ConnectionInterface;
use Illuminate\Support\Facades\DB;

/** Database authority; short-lived shared snapshots never become durable authority. */
final class DatabaseRuntimeModeStore implements RuntimeModeStore
{
    private const MODES = ['disabled', 'monitor', 'protect', 'strict'];

    public function __construct(private State $state, private Redactor $redactor, private Clock $clock) {}

    public function snapshot(): array
    {
        try {
            $scope = $this->scope();
            $key = $this->cacheKey($scope);
            $cache = $this->state->cache();
            $snapshot = $cache->get($key);
            if ($snapshot !== null && ! $cache->get($key.':refreshing', false)) {
                $validated = $this->cached($snapshot, $scope);
                if ($validated !== null) {
                    return $validated;
                }
            }
            $store = $cache->getStore();
            if (! $store instanceof LockProvider) {
                throw new \RuntimeException('Runtime mode reconstruction requires a lock-capable cache.');
            }

            return $store->lock($key.':build', 10)->block(2, function () use ($cache, $scope, $key): array {
                $current = $cache->get($key);
                if ($current !== null && ! $cache->get($key.':refreshing', false)) {
                    $validated = $this->cached($current, $scope);
                    if ($validated !== null) {
                        return $validated;
                    }
                }
                $db = $this->connection();

                return $db->transaction(function () use ($db, $cache, $scope, $key): array {
                    $row = $this->row($db, $scope);
                    $snapshot = $this->fromRow($row, $scope);
                    // Publication stays under the database row lock, so an old reader
                    // cannot republish after a newer committed administrative update.
                    if (! $cache->put($key, $this->seal($snapshot), 5)) {
                        throw new \RuntimeException('Cannot publish runtime mode snapshot.');
                    }
                    $cache->forget($key.':refreshing');

                    return $snapshot;
                }, 3);
            });
        } catch (\Throwable $error) {
            throw new ControlUnavailable('mode', $error);
        }
    }

    public function change(?string $mode, string $actor, ?int $expectedRevision = null): array
    {
        if (($mode !== null && ! in_array($mode, self::MODES, true)) || $actor === '' || strlen($actor) > 256 || ($expectedRevision !== null && $expectedRevision < 0)) {
            throw new \InvalidArgumentException('Invalid runtime mode operation.');
        }
        try {
            $scope = $this->scope();
            $key = $this->cacheKey($scope);
            $cache = $this->state->cache();
            $db = $this->connection();

            return $db->transaction(function () use ($db, $cache, $scope, $key, $mode, $actor, $expectedRevision): array {
                $before = $this->fromRow($this->row($db, $scope), $scope);
                if ($expectedRevision !== null && $before['revision'] !== $expectedRevision) {
                    throw new \LogicException('Runtime mode revision conflict.');
                }
                if ($before['revision'] >= PHP_INT_MAX) {
                    throw new \RuntimeException('Runtime mode revision exhausted.');
                }
                if (! $cache->forever($key.':refreshing', true)) {
                    throw new \RuntimeException('Cannot invalidate runtime mode snapshot.');
                }
                $cache->forget($key);
                if ($cache->get($key) !== null) {
                    throw new \RuntimeException('Runtime mode snapshot invalidation failed.');
                }
                $revision = $before['revision'] + 1;
                $actorId = $this->redactor->fingerprint($actor);
                $db->table('security_runtime_modes')->where('scope', $scope)->update(['revision' => $revision, 'mode' => $mode, 'updated_at' => now()]);
                $db->table('security_runtime_mode_history')->insert(['scope' => $scope, 'revision' => $revision, 'mode' => $mode, 'actor' => $actorId, 'created_at' => now()]);
                $db->table('security_audit_logs')->insert(['actor' => $actorId, 'action' => 'runtime.mode', 'details' => json_encode(['scope' => $scope, 'revision' => $revision, 'before' => $before['mode'], 'after' => $mode], JSON_THROW_ON_ERROR), 'created_at' => now()]);
                // Retain the last 250 local mode versions; general audit retention
                // follows the host's audit policy, not request-selected identities.
                if ($revision >= 250) {
                    $db->table('security_runtime_mode_history')->where('scope', $scope)->where('revision', '<=', $revision - 250)->delete();
                }

                // Do not publish uncommitted administrative state. The next reader
                // rebuilds from the committed row under its database lock.
                return ['scope' => $scope, 'revision' => $revision, 'mode' => $mode];
            }, 3);
        } catch (\Throwable $error) {
            throw new ControlUnavailable('mode', $error);
        }
    }

    public function history(int $limit = 50): array
    {
        if ($limit < 1 || $limit > 250) {
            throw new \InvalidArgumentException('Invalid runtime mode history limit.');
        }

        return $this->connection()->table('security_runtime_mode_history')->where('scope', $this->scope())->orderByDesc('revision')->limit($limit)->get()->map(fn ($row) => (array) $row)->all();
    }

    public function cacheKey(?string $scope = null): string
    {
        return $this->state->key('runtime.mode:'.($scope ?? $this->scope()));
    }

    private function scope(): string
    {
        $application = config('security.application');
        $prefix = config('security.prefix');
        if (! is_string($application) || $application === '' || strlen($application) > 256 || ! is_string($prefix) || $prefix === '' || strlen($prefix) > 128) {
            throw new \InvalidArgumentException('Runtime modes require bounded application and cache namespaces.');
        }

        return hash('sha256', json_encode([$application, $prefix], JSON_THROW_ON_ERROR));
    }

    private function connection(): ConnectionInterface
    {
        $db = DB::connection(config('security.runtime.connection'));
        if ($db->transactionLevel() !== 0) {
            throw new \LogicException('Runtime mode authority requires an autonomous connection outside host transactions.');
        }

        return $db;
    }

    private function row(ConnectionInterface $db, string $scope): object
    {
        $row = $db->table('security_runtime_modes')->where('scope', $scope)->lockForUpdate()->first();
        if ($row === null) {
            // Import the old cache-only override once. A mixed old/new worker
            // deployment is unsupported: stop old workers before this upgrade.
            $legacy = $this->state->read($this->state->key('mode'));
            if ($legacy !== null && ! in_array($legacy, self::MODES, true)) {
                throw new \UnexpectedValueException('Invalid legacy runtime mode.');
            }
            $created = $db->table('security_runtime_modes')->insertOrIgnore(['scope' => $scope, 'revision' => 0, 'mode' => $legacy, 'created_at' => now(), 'updated_at' => now()]);
            if ($created !== 0 && $legacy !== null) {
                $actor = $this->redactor->fingerprint('legacy-mode-migration');
                $db->table('security_runtime_mode_history')->insert(['scope' => $scope, 'revision' => 0, 'mode' => $legacy, 'actor' => $actor, 'created_at' => now()]);
                $db->table('security_audit_logs')->insert(['actor' => $actor, 'action' => 'runtime.mode_import', 'details' => json_encode(['scope' => $scope, 'mode' => $legacy], JSON_THROW_ON_ERROR), 'created_at' => now()]);
            }
            $row = $db->table('security_runtime_modes')->where('scope', $scope)->lockForUpdate()->first();
        }
        if ($row === null) {
            throw new \RuntimeException('Runtime mode authority was not initialized.');
        }

        return $row;
    }

    private function fromRow(object $row, string $scope): array
    {
        $revision = filter_var($row->revision, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]);
        if ($revision === false) {
            throw new \UnexpectedValueException('Invalid runtime mode revision.');
        }

        return $this->validate(['scope' => $row->scope, 'revision' => $revision, 'mode' => $row->mode], $scope);
    }

    private function validate(mixed $snapshot, string $scope): array
    {
        if (! is_array($snapshot) || array_keys($snapshot) !== ['scope', 'revision', 'mode'] || $snapshot['scope'] !== $scope || ! is_int($snapshot['revision']) || $snapshot['revision'] < 0 || ($snapshot['mode'] !== null && ! in_array($snapshot['mode'], self::MODES, true))) {
            throw new \UnexpectedValueException('Invalid runtime mode snapshot.');
        }

        return $snapshot;
    }

    private function seal(array $snapshot): array
    {
        $payload = ['snapshot' => $snapshot, 'expires' => $this->clock->timestamp() + 5];

        return $payload + ['signature' => $this->redactor->fingerprint('RuntimeModeSnapshot:v1:'.json_encode($payload, JSON_THROW_ON_ERROR))];
    }

    private function cached(mixed $envelope, string $scope): ?array
    {
        if (! is_array($envelope) || array_keys($envelope) !== ['snapshot', 'expires', 'signature'] || ! is_int($envelope['expires']) || ! is_string($envelope['signature']) || ! preg_match('/^[a-f0-9]{64}$/D', $envelope['signature'])) {
            throw new \UnexpectedValueException('Invalid runtime mode cache envelope.');
        }
        $snapshot = $this->validate($envelope['snapshot'], $scope);
        $expected = $this->redactor->fingerprint('RuntimeModeSnapshot:v1:'.json_encode(['snapshot' => $snapshot, 'expires' => $envelope['expires']], JSON_THROW_ON_ERROR));
        if (! hash_equals($expected, $envelope['signature']) || $envelope['expires'] > $this->clock->timestamp() + 5) {
            throw new \UnexpectedValueException('Unauthenticated runtime mode snapshot or clock rollback.');
        }

        return $envelope['expires'] <= $this->clock->timestamp() ? null : $snapshot;
    }
}
