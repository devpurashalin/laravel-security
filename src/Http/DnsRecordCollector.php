<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Http;

/** DNS-only worker helper. No HTTP, filesystem resolution or request state. */
final class DnsRecordCollector
{
    public function collect(string $host, callable $lookup): array
    {
        $pending = [$host];
        $seen = [];
        $addresses = [];
        $recordsSeen = 0;
        while ($pending !== []) {
            $name = array_shift($pending);
            if (isset($seen[$name])) {
                continue;
            }
            if (count($seen) >= 5 || strlen($name) > 253 || ! preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/iD', $name)) {
                throw new \RuntimeException('DNS alias chain exceeds its policy.');
            }
            $seen[$name] = true;
            $records = $lookup($name);
            if (! is_array($records) || $records === [] || ($recordsSeen += count($records)) > 64) {
                throw new \RuntimeException('DNS record budget exceeded or lookup failed.');
            }
            foreach ($records as $record) {
                if (isset($record['ip'])) {
                    $addresses[] = $record['ip'];
                }
                if (isset($record['ipv6'])) {
                    $addresses[] = $record['ipv6'];
                }
                if (isset($record['target'])) {
                    if (! is_string($record['target'])) {
                        throw new \RuntimeException('Invalid DNS alias.');
                    }
                    $pending[] = strtolower(rtrim($record['target'], '.'));
                }
                if (count($addresses) > 16 || count($pending) > 16) {
                    throw new \RuntimeException('DNS address budget exceeded.');
                }
            }
        }
        if ($addresses === []) {
            throw new \RuntimeException('DNS returned no addresses.');
        }
        foreach ($addresses as $address) {
            if (! is_string($address) || ! filter_var($address, FILTER_VALIDATE_IP)) {
                throw new \RuntimeException('Invalid DNS address.');
            }
        }

        return array_values(array_unique($addresses));
    }
}
