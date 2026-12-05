<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Idempotency;

use DevpuraShalin\Security\Contracts\UncertainIdempotencyStore;
use DevpuraShalin\Security\Data\IdempotencyClaim;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Services\Redactor;
use Illuminate\Database\Connection;
use Illuminate\Database\DatabaseManager;

final class DatabaseIdempotencyStore implements UncertainIdempotencyStore
{
    private Connection $connection;

    public function __construct(DatabaseManager $database)
    {
        $name = config('security.api.idempotency.connection');
        if ($name !== null && ! is_string($name)) {
            throw new ControlUnavailable('idempotency_connection');
        }
        $this->connection = $database->connection($name);
    }

    public function claim(string $id, string $requestHash, int $seconds): IdempotencyClaim
    {
        if (! preg_match('/^[a-f0-9]{64}$/D', $id) || ! preg_match('/^[a-f0-9]{64}$/D', $requestHash) || $seconds < 60 || $seconds > 604800) {
            throw new \InvalidArgumentException('Invalid idempotency claim.');
        }

        return $this->transaction(function () use ($id, $requestHash, $seconds) {
            $records = $this->lock();
            $now = $this->now();
            $records -= $this->removeExpired(100, $now);
            $row = $this->connection->table('security_idempotency')->where('id', $id)->lockForUpdate()->first();
            if ($row !== null && (in_array($row->state, ['pending', 'uncertain'], true) || (int) $row->expires > $now)) {
                $this->count($records);

                return new IdempotencyClaim(hash_equals($row->request_hash, $requestHash) ? $row->state : 'conflict', $id, null, (int) $row->expires, $row->response_status);
            }
            if ($row !== null) {
                $this->connection->table('security_idempotency')->where('id', $id)->delete();
                $records--;
            }
            $maximum = config('security.api.idempotency.max_records');
            if (! is_int($maximum) || $maximum < 1 || $maximum > 1000000 || $records >= $maximum) {
                throw new \RuntimeException('Idempotency capacity unavailable.');
            }
            $owner = bin2hex(random_bytes(16));
            $expires = $now + $seconds;
            $this->connection->table('security_idempotency')->insert(['id' => $id, 'request_hash' => $requestHash, 'owner' => $owner, 'state' => 'pending', 'expires' => $expires]);
            $this->count($records + 1);

            return new IdempotencyClaim('owned', $id, $owner, $expires);
        });
    }

    public function finish(IdempotencyClaim $claim, int $responseStatus): void
    {
        $this->complete($claim, $responseStatus, $responseStatus >= 500);
    }

    public function finishUncertain(IdempotencyClaim $claim, int $responseStatus): void
    {
        $this->complete($claim, $responseStatus, true);
    }

    private function complete(IdempotencyClaim $claim, int $responseStatus, bool $uncertain): void
    {
        if ($claim->owner === null || $claim->state !== 'owned' || $responseStatus < 100 || $responseStatus > 599) {
            throw new \InvalidArgumentException('Invalid idempotency completion.');
        }
        $this->transaction(function () use ($claim, $responseStatus, $uncertain) {
            $state = $uncertain ? 'uncertain' : 'completed';
            $this->lock();
            $existing = $this->connection->table('security_idempotency')->where('id', $claim->id)->where('owner', $claim->owner)->lockForUpdate()->first();
            if ($existing !== null && $existing->state === $state && (int) $existing->response_status === $responseStatus) {
                return;
            }
            $changed = $this->connection->table('security_idempotency')->where('id', $claim->id)->where('owner', $claim->owner)->where('state', 'pending')->update(['state' => $state, 'response_status' => $responseStatus]);
            if ($changed !== 1) {
                throw new \RuntimeException('Idempotency ownership expired or was replaced.');
            }
        });
    }

    public function resolve(string $id, int $responseStatus, string $actor): void
    {
        if (! preg_match('/^[a-f0-9]{64}$/D', $id) || $responseStatus < 200 || $responseStatus > 499 || $actor === '' || strlen($actor) > 128) {
            throw new \InvalidArgumentException('Invalid administrative reconciliation.');
        }
        $this->transaction(function () use ($id, $responseStatus, $actor) {
            $this->lock();
            $row = $this->connection->table('security_idempotency')->where('id', $id)->lockForUpdate()->first();
            if ($row === null || ! in_array($row->state, ['pending', 'uncertain'], true)) {
                throw new \RuntimeException('Only unresolved claims can be reconciled.');
            }
            // Explicit operator action after business reconciliation, never automatic takeover.
            $expires = $this->now() + 604800;
            $this->connection->table('security_idempotency')->where('id', $id)->update(['state' => 'completed', 'response_status' => $responseStatus, 'expires' => $expires, 'owner' => bin2hex(random_bytes(16))]);
            $this->connection->table('security_audit_logs')->insert(['actor' => app(Redactor::class)->fingerprint($actor), 'action' => 'idempotency.resolve', 'details' => json_encode(['id' => $id, 'previous' => $row->state, 'response_status' => $responseStatus], JSON_THROW_ON_ERROR), 'created_at' => now()]);
        });
    }

    public function prune(int $maximum = 1000): int
    {
        if ($maximum < 1 || $maximum > 1000) {
            throw new \InvalidArgumentException('Invalid prune batch.');
        }

        return $this->transaction(function () use ($maximum) {
            $records = $this->lock();
            $removed = $this->removeExpired($maximum, $this->now());
            $this->count($records - $removed);

            return $removed;
        });
    }

    private function removeExpired(int $maximum, int $now): int
    {
        $ids = $this->connection->table('security_idempotency')->where('state', 'completed')->where('expires', '<=', $now)->orderBy('expires')->limit($maximum)->lockForUpdate()->pluck('id')->all();

        return $ids === [] ? 0 : $this->connection->table('security_idempotency')->whereIn('id', $ids)->where('state', 'completed')->where('expires', '<=', $now)->delete();
    }

    private function lock(): int
    {
        $row = $this->connection->table('security_idempotency_capacity')->where('id', 1)->lockForUpdate()->first();
        if ($row === null || (int) $row->records < 0) {
            throw new \RuntimeException('Idempotency capacity state unavailable.');
        }

        return (int) $row->records;
    }

    private function count(int $records): void
    {
        if ($records < 0) {
            throw new \RuntimeException('Invalid idempotency capacity.');
        }
        $this->connection->table('security_idempotency_capacity')->where('id', 1)->update(['records' => $records]);
    }

    private function now(): int
    {
        $query = match ($this->connection->getDriverName()) {
            'mysql', 'mariadb' => 'select unix_timestamp() as epoch',
            'pgsql' => 'select extract(epoch from clock_timestamp()) as epoch',
            'sqlite' => "select cast(strftime('%s','now') as integer) as epoch",
            default => throw new \RuntimeException('Unsupported idempotency database.'),
        };

        return (int) $this->connection->selectOne($query)->epoch;
    }

    private function transaction(\Closure $operation): mixed
    {
        try {
            if ($this->connection->transactionLevel() !== 0) {
                throw new \RuntimeException('Idempotency needs an autonomous ledger connection.');
            }

            return $this->connection->transaction($operation, 5);
        } catch (\Throwable $error) {
            throw new ControlUnavailable('idempotency', $error);
        }
    }
}
