<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

/** No raw payload/evidence columns are exported. Callers own scope and authorization. */
final class IncidentExportWriter
{
    private const FIELDS = ['id', 'application', 'tenant', 'score', 'action', 'status', 'occurrences', 'first_seen', 'last_seen', 'assignee', 'resolution', 'rules'];

    public function __construct(private Redactor $redactor) {}

    public function write(#[\SensitiveParameter] iterable $rows, mixed $output, string $format, int $maximumRows = 10000, int $maximumBytes = 33554432, ?float $deadline = null): array
    {
        if (! is_resource($output) || ! in_array($format, ['csv', 'json'], true) || $maximumRows < 1 || $maximumRows > 100000 || $maximumBytes < 1 || $maximumBytes > 33554432) {
            throw new \InvalidArgumentException('Invalid incident export budget.');
        }
        $deadline ??= hrtime(true) / 1e9 + 30;
        if (! is_finite($deadline)) {
            throw new \InvalidArgumentException('Invalid incident export deadline.');
        }
        $count = 0;
        $bytes = 0;
        $hash = hash_init('sha256');
        $emit = function (string $chunk) use ($output, $maximumBytes, $deadline, &$bytes, $hash): void {
            if (hrtime(true) / 1e9 >= $deadline || strlen($chunk) > $maximumBytes - $bytes) {
                throw new \RuntimeException('Incident export budget exhausted.');
            }
            $offset = 0;
            while ($offset < strlen($chunk)) {
                $written = fwrite($output, substr($chunk, $offset));
                if ($written === false || $written === 0) {
                    throw new \RuntimeException('Incident export storage unavailable.');
                }
                $offset += $written;
            }
            $bytes += strlen($chunk);
            hash_update($hash, $chunk);
        };
        $csv = $format === 'csv' ? fopen('php://memory', 'w+b') : null;
        try {
            $emit($format === 'json' ? '[' : $this->csv(self::FIELDS, $csv));
            foreach ($rows as $row) {
                if (++$count > $maximumRows) {
                    throw new \RuntimeException('Incident export row limit exceeded.');
                }
                $record = $this->record($row);
                if ($format === 'json') {
                    $emit(($count > 1 ? ',' : '').json_encode($record, JSON_HEX_TAG | JSON_THROW_ON_ERROR));
                } else {
                    $cells = [];
                    foreach (self::FIELDS as $field) {
                        $value = $record[$field];
                        $text = is_array($value) ? json_encode($value, JSON_THROW_ON_ERROR) : (string) $value;
                        $cells[] = preg_match('/^[\s\p{Z}]*[=+@-]/u', $text) ? "'".$text : $text;
                    }
                    $emit($this->csv($cells, $csv));
                }
            }
            if ($format === 'json') {
                $emit(']');
            }
            if (! fflush($output)) {
                throw new \RuntimeException('Incident export flush failed.');
            }

            return ['rows' => $count, 'bytes' => $bytes, 'sha256' => hash_final($hash)];
        } finally {
            if (is_resource($csv)) {
                fclose($csv);
            }
        }
    }

    private function record(#[\SensitiveParameter] mixed $row): array
    {
        if (! is_object($row) || ! is_string($row->payload ?? null) || strlen($row->payload) > 65536) {
            throw new \RuntimeException('Invalid stored incident export record.');
        }
        try {
            $payload = json_decode($row->payload, true, 16, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new \RuntimeException('Invalid stored incident metadata.');
        }
        if (! is_array($payload)) {
            throw new \RuntimeException('Invalid stored incident metadata.');
        }
        $rules = [];
        foreach (array_slice(is_array($payload['rules'] ?? null) ? $payload['rules'] : [], 0, 64) as $rule) {
            if (is_array($rule)) {
                $rules[] = $this->redactor->clean(array_intersect_key($rule, array_flip(['rule', 'category', 'severity', 'score', 'confidence', 'component'])));
            }
        }
        $record = [];
        foreach (self::FIELDS as $field) {
            $record[$field] = $field === 'rules' ? $rules : $this->redactor->clean($field === 'application' ? ($payload['application'] ?? null) : ($row->{$field} ?? null));
        }

        return $record;
    }

    private function csv(array $fields, mixed $stream): string
    {
        if (! is_resource($stream) || ! rewind($stream) || ! ftruncate($stream, 0) || fputcsv($stream, $fields, ',', '"', '', "\r\n") === false || ! rewind($stream)) {
            throw new \RuntimeException('Cannot encode incident CSV.');
        }
        $value = stream_get_contents($stream, 1048577);
        if (! is_string($value) || strlen($value) > 1048576) {
            throw new \RuntimeException('Cannot read incident CSV.');
        }

        return $value;
    }
}
