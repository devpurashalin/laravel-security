<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;

/** Keyset pages bound PDO buffering; a snapshot prevents moving-page duplicates. */
final class IncidentExportQuery
{
    public function write(Builder $query, mixed $output, string $format, int $maximumRows, int $maximumBytes, float $deadline): array
    {
        $orders = $query->orders ?? [];
        $column = $orders[0]['column'] ?? null;
        $direction = $orders[0]['direction'] ?? null;
        if (! in_array($column, ['first_seen', 'last_seen', 'score', 'occurrences'], true) || ! in_array($direction, ['asc', 'desc'], true) || count($orders) !== 2 || ($orders[1]['column'] ?? null) !== 'id' || ($orders[1]['direction'] ?? null) !== $direction) {
            throw new \InvalidArgumentException('Export requires a deterministic supported ordering.');
        }
        $db = $query->getConnection();
        if (! $db instanceof Connection) {
            throw new \RuntimeException('Unsupported export snapshot connection.');
        }
        if ($db->transactionLevel() !== 0 || ! in_array($db->getDriverName(), ['mysql', 'pgsql', 'sqlite'], true)) {
            throw new \RuntimeException('Export requires a supported autonomous snapshot.');
        }
        try {
            if ($db->getDriverName() === 'mysql') {
                $db->statement('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
            }
            $db->beginTransaction();
            if ($db->getDriverName() === 'pgsql') {
                $db->statement('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY');
            }
            $receipt = app(IncidentExportWriter::class)->write($this->rows($query, $column, $direction, $maximumRows + 1, $deadline), $output, $format, $maximumRows, $maximumBytes, $deadline);
            $db->commit();

            return $receipt;
        } catch (\Throwable $error) {
            if ($db->transactionLevel() > 0) {
                $db->rollBack();
            }
            throw $error;
        }
    }

    private function rows(Builder $query, string $column, string $direction, int $remaining, float $deadline): \Generator
    {
        $cursor = null;
        $comparison = $direction === 'asc' ? '>' : '<';
        while ($remaining > 0) {
            if (hrtime(true) / 1e9 >= $deadline) {
                throw new \RuntimeException('Incident export query deadline expired.');
            }
            $size = min(25, $remaining);
            $page = (clone $query)->reorder($column, $direction)->orderBy('id', $direction)->limit($size);
            if ($cursor !== null) {
                $page->where(function (Builder $next) use ($column, $comparison, $cursor) {
                    $next->where($column, $comparison, $cursor['value'])->orWhere(function (Builder $tie) use ($column, $comparison, $cursor) {
                        $tie->where($column, $cursor['value'])->where('id', $comparison, $cursor['id']);
                    });
                });
            }
            $records = $page->get();
            foreach ($records as $row) {
                $cursor = ['value' => $row->{$column}, 'id' => $row->id];
                yield $row;
            }
            $remaining -= count($records);
            if (count($records) < $size) {
                return;
            }
        }
    }
}
