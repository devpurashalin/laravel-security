<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use Illuminate\Database\Connection;
use Illuminate\Support\Facades\DB;

/** A host may configure a separate authoritative UTC connection without changing business queries. */
final class IncidentDatabase
{
    private static ?\WeakMap $verified = null;

    public static function connection(bool $autonomous = false): Connection
    {
        $name = config('security.incidents.database_connection');
        if ($name !== null && (! is_string($name) || ! preg_match('/^[A-Za-z0-9_-]{1,64}$/D', $name))) {
            throw new \InvalidArgumentException('Invalid incident connection name.');
        }
        try {
            $db = DB::connection($name);
            if ($autonomous && $db->transactionLevel() !== 0) {
                throw new \RuntimeException('Active host transaction.');
            }
            $db->reconnectIfMissingConnection();
            $pdo = $db->getPdo();
            self::$verified ??= new \WeakMap;
            if (isset(self::$verified[$pdo])) {
                return $db;
            }
            $utc = match ($db->getDriverName()) {
                'sqlite' => true,
                'pgsql' => self::utcZone($db->selectOne("select current_setting('TimeZone') as shield_zone", [], false)->shield_zone ?? null),
                'mysql' => self::mysqlUtc($db),
                default => false,
            };
        } catch (\Throwable) {
            throw new \RuntimeException('Incident database unavailable or not autonomous.');
        }
        if (! $utc) {
            throw new \RuntimeException('Incident database connections must use UTC.');
        }
        self::$verified[$pdo] = true;

        return $db;
    }

    private static function mysqlUtc(Connection $db): bool
    {
        $row = $db->selectOne('select @@session.time_zone as shield_session, @@system_time_zone as shield_system', [], false);
        if (! is_object($row)) {
            return false;
        }

        return self::utcZone($row->shield_session ?? null) || (($row->shield_session ?? null) === 'SYSTEM' && self::utcZone($row->shield_system ?? null));
    }

    private static function utcZone(mixed $zone): bool
    {
        return is_string($zone) && in_array(strtoupper($zone), ['UTC', 'ETC/UTC', 'GMT', 'ETC/GMT', 'UCT', '+00:00', '00:00'], true);
    }

    public static function now(Connection $db): \DateTimeImmutable
    {
        $row = $db->selectOne('select CURRENT_TIMESTAMP as shield_now', [], false);
        if (! is_object($row) || ! is_string($row->shield_now ?? null)) {
            throw new \RuntimeException('Incident database clock unavailable.');
        }

        return new \DateTimeImmutable($row->shield_now, new \DateTimeZone('UTC'));
    }
}
