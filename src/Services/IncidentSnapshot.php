<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use Illuminate\Database\Connection;

/** One autonomous, repeatable, read-only generation phase; no host transaction reuse. */
final class IncidentSnapshot
{
    public function read(Connection $db, #[\SensitiveParameter] \Closure $operation): mixed
    {
        if ($db->transactionLevel() !== 0 || ! in_array($db->getDriverName(), ['mysql', 'pgsql', 'sqlite'], true)) {
            throw new \RuntimeException('Generation requires a supported autonomous snapshot.');
        }
        try {
            if ($db->getDriverName() === 'mysql') {
                $db->statement('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
            }
            $db->beginTransaction();
            if ($db->getDriverName() === 'pgsql') {
                $db->statement('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY');
            }
            $result = $operation();
            $db->commit();

            return $result;
        } catch (\Throwable $error) {
            if ($db->transactionLevel() > 0) {
                $db->rollBack();
            }
            throw $error;
        }
    }
}
