<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\IncidentExportStore;
use DevpuraShalin\Security\Files\PrivateQuarantineDisk;
use DevpuraShalin\Security\Files\QuarantineFile;
use DevpuraShalin\Security\Jobs\BuildIncidentExport;
use Illuminate\Database\Connection;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;

/** Bounded, encrypted local artifacts; no public URLs or original filenames. */
final class DatabaseIncidentExportStore implements IncidentExportStore
{
    private const RESERVATION = 33554432;

    private const STORAGE_RESERVATION = 33565216;

    public function request(?string $tenant, string $actor, string $format, #[\SensitiveParameter] array $filters): array
    {
        $db = $this->database();
        $this->identity($tenant, $actor);
        $connection = config('security.incidents.exports.queue_connection') ?? config('queue.default');
        $driver = is_string($connection) ? config('queue.connections.'.$connection.'.driver') : null;
        if (! in_array($driver, ['database', 'redis', 'sqs', 'beanstalkd'], true)) {
            throw new \RuntimeException('Private exports require a durable asynchronous queue connection.');
        }
        if (in_array($driver, ['database', 'redis'], true) && (! is_int(config('queue.connections.'.$connection.'.retry_after')) || config('queue.connections.'.$connection.'.retry_after') < 120)) {
            throw new \RuntimeException('Private export queue retry_after must be at least 120 seconds.');
        }
        if (! in_array($format, ['json', 'csv'], true)) {
            throw new \InvalidArgumentException('Invalid incident export format.');
        }
        $filters = IncidentFilters::validate($filters);
        $scope = IncidentScope::application();
        $id = bin2hex(random_bytes(16));
        $now = $this->now($db);
        $record = $db->transaction(function () use ($db, $scope, $id, $tenant, $actor, $format, $filters, $now) {
            $db->table('security_incident_export_capacity')->insertOrIgnore(['scope' => $scope, 'jobs' => 0, 'bytes' => 0]);
            $capacity = $db->table('security_incident_export_capacity')->where('scope', $scope)->lockForUpdate()->first();
            if ($capacity === null || $capacity->jobs >= 8 || $capacity->bytes > 8 * self::STORAGE_RESERVATION - self::STORAGE_RESERVATION || $db->table('security_incident_exports')->where('scope', $scope)->where('tenant', $tenant)->count() >= 2) {
                throw new \RuntimeException('Private incident export capacity exhausted.');
            }
            $record = ['id' => $id, 'scope' => $scope, 'tenant' => $tenant, 'actor' => $actor, 'format' => $format, 'filters' => json_encode($filters, JSON_THROW_ON_ERROR), 'state' => 'pending', 'created_at' => $now->format('Y-m-d H:i:s'), 'expires_at' => $now->modify('+1 hour')->format('Y-m-d H:i:s')];
            $db->table('security_incident_exports')->insert($record);
            $db->table('security_incident_export_capacity')->where('scope', $scope)->update(['jobs' => (int) $capacity->jobs + 1, 'bytes' => (int) $capacity->bytes + self::STORAGE_RESERVATION]);
            $this->audit($db, $actor, 'requested', $id, ['format' => $format]);

            return $record;
        }, 5);
        try {
            dispatch((new BuildIncidentExport($id))->onConnection(config('security.incidents.exports.queue_connection'))->onQueue(config('security.incidents.exports.queue', 'security')));
        } catch (\Throwable $error) {
            $db->table('security_incident_exports')->where('scope', $scope)->where('id', $id)->where('state', 'pending')->update(['state' => 'failed']);
            throw $error;
        }

        return $this->present((object) $record);
    }

    public function process(string $id): void
    {
        $db = $this->database();
        $this->id($id);
        $scope = IncidentScope::application();
        $now = $this->now($db);
        $owner = bin2hex(random_bytes(16));
        $record = $db->transaction(function () use ($db, $scope, $id, $now, $owner) {
            $query = $db->table('security_incident_exports')->where('scope', $scope)->where('id', $id);
            $record = (clone $query)->lockForUpdate()->first();
            if ($record === null || $record->expires_at <= $now->format('Y-m-d H:i:s')) {
                throw new \RuntimeException('Private incident export expired or missing.');
            }
            if ($record->state === 'ready') {
                return null;
            }
            if ($record->state !== 'pending' && ! ($record->state === 'working' && $record->lease_until <= $now->format('Y-m-d H:i:s'))) {
                throw new \RuntimeException('Private incident export is not available for building.');
            }
            if ($record->object !== null && ! $this->disk()->remove($scope, $record->object)) {
                throw new \RuntimeException('Previous private export remains busy.');
            }
            $object = bin2hex(random_bytes(16));
            $changes = ['state' => 'working', 'owner' => $owner, 'object' => $object, 'lease_until' => $now->modify('+120 seconds')->format('Y-m-d H:i:s')];
            $query->update($changes);

            return (object) (array_replace((array) $record, $changes));
        });
        if ($record === null) {
            return;
        }
        $plain = null;
        $key = null;
        $finished = false;
        try {
            $plain = PrivateExportWorkspace::open();
            $deadline = hrtime(true) / 1e9 + 45;
            $filters = json_decode($record->filters, true, 8, JSON_THROW_ON_ERROR);
            if (! is_array($filters)) {
                throw new \RuntimeException('Invalid private export filters.');
            }
            $query = IncidentFilters::apply($db->table('security_incidents')->where('application_scope', $scope)->where('tenant', $record->tenant), $filters)->limit(100001);
            $receipt = app(IncidentExportQuery::class)->write($query, $plain, $record->format, 100000, self::RESERVATION, $deadline);
            if (! rewind($plain)) {
                throw new \RuntimeException('Cannot rewind private export.');
            }
            $key = random_bytes(32);
            $record->bytes = $receipt['bytes'];
            $record->rows = $receipt['rows'];
            $record->digest = $receipt['sha256'];
            $stored = $this->disk()->write($scope, $record->object, $plain, $key, $this->associated($record), $record->bytes, $deadline);
            if (! hash_equals($record->digest, $stored['digest'])) {
                throw new \RuntimeException('Private export digest changed.');
            }
            $wrapped = $this->wrap($key);
            $mac = $this->receipt($record, $key);
            $db->transaction(function () use ($db, $scope, $id, $owner, $record, $wrapped, $mac) {
                $now = $this->now($db)->format('Y-m-d H:i:s');
                $changed = $db->table('security_incident_exports')->where('scope', $scope)->where('id', $id)->where('owner', $owner)->where('state', 'working')->where('lease_until', '>', $now)->where('expires_at', '>', $now)->update(['state' => 'ready', 'wrapped_key' => $wrapped, 'receipt' => $mac, 'bytes' => $record->bytes, 'rows' => $record->rows, 'digest' => $record->digest, 'owner' => null, 'lease_until' => null]);
                if ($changed !== 1) {
                    throw new \RuntimeException('Private export build ownership expired.');
                }
                $this->audit($db, $record->actor, 'ready', $id, ['rows' => $record->rows, 'bytes' => $record->bytes]);
            });
            $finished = true;
        } finally {
            if (is_resource($plain)) {
                fclose($plain);
            }
            if (is_string($key)) {
                sodium_memzero($key);
            }
            if (! $finished) {
                try {
                    $this->disk()->remove($scope, $record->object);
                } finally {
                    $db->table('security_incident_exports')->where('scope', $scope)->where('id', $id)->where('owner', $owner)->where('state', 'working')->update(['state' => 'failed', 'owner' => null, 'lease_until' => null]);
                }
            }
        }
    }

    public function find(string $id, ?string $tenant, string $actor): ?array
    {
        $db = $this->database();
        $this->id($id);
        $this->identity($tenant, $actor);
        $row = $db->table('security_incident_exports')->where('scope', IncidentScope::application())->where('id', $id)->where('tenant', $tenant)->where('actor', $actor)->first();
        if ($row !== null && $row->expires_at <= $this->now($db)->format('Y-m-d H:i:s')) {
            $row->state = 'expired';
        }

        return $row === null ? null : $this->present($row);
    }

    public function open(string $id, ?string $tenant, string $actor): QuarantineFile
    {
        $db = $this->database();
        $this->id($id);
        $this->identity($tenant, $actor);
        $scope = IncidentScope::application();
        $row = $db->table('security_incident_exports')->where('scope', $scope)->where('id', $id)->where('tenant', $tenant)->where('actor', $actor)->first();
        if ($row === null || $row->state !== 'ready' || $row->expires_at <= $this->now($db)->format('Y-m-d H:i:s')) {
            throw new \RuntimeException('Private incident export unavailable.');
        }
        $key = base64_decode(Crypt::decryptString($row->wrapped_key), true);
        if (! is_string($key) || strlen($key) !== 32) {
            throw new \RuntimeException('Invalid private export key.');
        }
        $disk = $this->disk();
        $opened = null;
        try {
            if (! hash_equals($this->receipt($row, $key), $row->receipt)) {
                throw new \RuntimeException('Private export approval changed.');
            }
            $opened = $disk->decrypt($scope, $row->object, $key, $this->associated($row), (int) $row->bytes, hrtime(true) / 1e9 + 30);
            if (! hash_equals($row->digest, $opened['digest'])) {
                throw new \RuntimeException('Private export content changed.');
            }
            $this->audit($db, $actor, 'download', $id, ['bytes' => (int) $row->bytes, 'digest' => $row->digest]);
            $stream = $opened['stream'];

            return new QuarantineFile($stream, $opened['path'], static fn () => $disk->closeWorking($scope, $row->object, $stream), app(OperationalReporter::class));
        } catch (\Throwable $error) {
            if (is_array($opened)) {
                $disk->closeWorking($scope, $row->object, $opened['stream']);
            }
            throw $error;
        } finally {
            sodium_memzero($key);
        }
    }

    public function prune(int $limit = 25): int
    {
        $db = $this->database();
        if ($limit < 1 || $limit > 100) {
            throw new \InvalidArgumentException('Invalid export prune budget.');
        }
        $scope = IncidentScope::application();
        $now = $this->now($db)->format('Y-m-d H:i:s');
        $ids = $db->table('security_incident_exports')->where('scope', $scope)->where('expires_at', '<=', $now)->orderBy('id')->limit($limit)->pluck('id');
        $deleted = 0;
        foreach ($ids as $id) {
            $deleted += $db->transaction(function () use ($db, $scope, $now, $id) {
                $capacity = $db->table('security_incident_export_capacity')->where('scope', $scope)->lockForUpdate()->first();
                $row = $db->table('security_incident_exports')->where('scope', $scope)->where('id', $id)->lockForUpdate()->first();
                if ($row === null || $row->expires_at > $now || ($row->state === 'working' && $row->lease_until > $now)) {
                    return 0;
                }
                if ($capacity === null || $capacity->jobs < 1 || $capacity->bytes < self::STORAGE_RESERVATION) {
                    throw new \RuntimeException('Private export capacity accounting inconsistent.');
                }
                if ($row->object !== null && ! $this->disk()->remove($scope, $row->object)) {
                    return 0;
                }
                $this->audit($db, 'system', 'pruned', $id, []);
                $db->table('security_incident_exports')->where('scope', $scope)->where('id', $id)->delete();
                $db->table('security_incident_export_capacity')->where('scope', $scope)->update(['jobs' => (int) $capacity->jobs - 1, 'bytes' => (int) $capacity->bytes - self::STORAGE_RESERVATION]);

                return 1;
            });
        }

        return $deleted;
    }

    public function remove(string $id, ?string $tenant, string $actor): bool
    {
        $db = $this->database();
        $this->id($id);
        $this->identity($tenant, $actor);
        $scope = IncidentScope::application();

        return $db->transaction(function () use ($db, $scope, $id, $tenant, $actor) {
            $capacity = $db->table('security_incident_export_capacity')->where('scope', $scope)->lockForUpdate()->first();
            $query = $db->table('security_incident_exports')->where('scope', $scope)->where('id', $id)->where('tenant', $tenant)->where('actor', $actor);
            $row = (clone $query)->lockForUpdate()->first();
            if ($row === null) {
                throw new \RuntimeException('Private incident export unavailable.');
            }
            if ($row->state === 'working' && $row->lease_until > $this->now($db)->format('Y-m-d H:i:s')) {
                return false;
            }
            if ($capacity === null || $capacity->jobs < 1 || $capacity->bytes < self::STORAGE_RESERVATION) {
                throw new \RuntimeException('Private export capacity accounting inconsistent.');
            }
            if ($row->object !== null && ! $this->disk()->remove($scope, $row->object)) {
                return false;
            }
            $this->audit($db, $actor, 'removed', $id, []);
            $query->delete();
            $db->table('security_incident_export_capacity')->where('scope', $scope)->update(['jobs' => (int) $capacity->jobs - 1, 'bytes' => (int) $capacity->bytes - self::STORAGE_RESERVATION]);

            return true;
        });
    }

    private function database(): Connection
    {
        if (config('security.incidents.exports.enabled') !== true || ! function_exists('sodium_crypto_secretstream_xchacha20poly1305_init_push')) {
            throw new \RuntimeException('Private incident exports are unavailable.');
        }
        $db = DB::connection();
        if ($db->transactionLevel() !== 0) {
            throw new \RuntimeException('Private incident exports require an autonomous database operation.');
        }

        return $db;
    }

    private function disk(): PrivateQuarantineDisk
    {
        return new PrivateQuarantineDisk(config('security.incidents.exports.path') ?? storage_path('app/security-incident-exports'));
    }

    private function now(Connection $db): \DateTimeImmutable
    {
        $row = $db->selectOne('select CURRENT_TIMESTAMP as shield_now');
        if (! is_object($row) || ! is_string($row->shield_now ?? null)) {
            throw new \RuntimeException('Database export clock unavailable.');
        }

        return new \DateTimeImmutable($row->shield_now, new \DateTimeZone('UTC'));
    }

    private function identity(?string $tenant, string $actor): void
    {
        if (! preg_match('/^[a-f0-9]{64}$/D', $actor) || ($tenant !== null && ($tenant === '' || strlen($tenant) > 255 || preg_match('//u', $tenant) !== 1 || preg_match('/[\x00-\x1f\x7f]/', $tenant)))) {
            throw new \InvalidArgumentException('Invalid trusted private export identity.');
        }
    }

    private function id(string $id): void
    {
        if (! preg_match('/^[a-f0-9]{32}$/D', $id)) {
            throw new \InvalidArgumentException('Invalid private export identifier.');
        }
    }

    private function associated(object $row): string
    {
        return json_encode(['incident-export-v1', $row->scope, $row->id, $row->object, $row->actor, (int) $row->bytes], JSON_THROW_ON_ERROR);
    }

    private function wrap(#[\SensitiveParameter] string $key): string
    {
        try {
            return Crypt::encryptString(base64_encode($key));
        } catch (\Throwable) {
            throw new \RuntimeException('Private export key wrapping unavailable.');
        }
    }

    private function receipt(object $row, #[\SensitiveParameter] string $key): string
    {
        return hash_hmac('sha256', json_encode([$this->associated($row), $row->tenant, $row->format, $row->filters, $row->expires_at, (int) $row->rows, $row->digest], JSON_THROW_ON_ERROR), $key);
    }

    private function present(object $row): array
    {
        return ['id' => $row->id, 'state' => $row->state, 'format' => $row->format, 'rows' => isset($row->rows) ? (int) $row->rows : null, 'bytes' => isset($row->bytes) ? (int) $row->bytes : null, 'expires_at' => $row->expires_at];
    }

    private function audit(Connection $db, string $actor, string $event, string $id, array $metadata): void
    {
        $db->table('security_audit_logs')->insert(['actor' => $actor, 'action' => 'incident.export_'.$event, 'details' => json_encode(['scope' => IncidentScope::application(), 'id' => $id] + $metadata, JSON_THROW_ON_ERROR), 'created_at' => $this->now($db)->format('Y-m-d H:i:s')]);
    }
}
