<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\TimedDnsResolver;
use DevpuraShalin\Security\Contracts\TimedProcessRunner;
use Symfony\Component\Process\PhpExecutableFinder;

final class SystemDnsResolver implements TimedDnsResolver
{
    public function resolve(string $host): array
    {
        return $this->resolveWithin($host, 2.0);
    }

    public function resolveWithin(string $host, float $remainingSeconds): array
    {
        if (! is_finite($remainingSeconds) || $remainingSeconds <= 0 || $remainingSeconds > 120 || strlen($host) > 253 || str_contains($host, '\\') || preg_match('/[\x00-\x20\x7f%]/', $host)) {
            throw new \InvalidArgumentException('Invalid DNS destination/deadline.');
        }
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            return [inet_ntop(inet_pton($host))];
        }
        if (! preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/iD', $host)) {
            throw new \InvalidArgumentException('Invalid DNS name.');
        }
        $binary = (new PhpExecutableFinder)->find(false);
        if ($binary === false) {
            throw new \RuntimeException('Bounded DNS requires PHP CLI or a custom timed resolver.');
        }
        $worker = __DIR__.'/../../resources/dns-worker.php';
        $runner = app()->bound(TimedProcessRunner::class) ? app(TimedProcessRunner::class) : new SymfonyProcessRunner;
        $result = $runner->runTimed([$binary, '-n', '-d', 'memory_limit=32M', $worker, $host], dirname($worker), min(2.0, $remainingSeconds), 65536);
        if ($result['exit_code'] !== 0 || $result['stderr'] !== '') {
            throw new \RuntimeException('Bounded DNS worker failed.');
        }
        $addresses = json_decode($result['output'], true, 4, JSON_THROW_ON_ERROR);
        if (! is_array($addresses) || ! array_is_list($addresses) || $addresses === [] || count($addresses) > 16) {
            throw new \RuntimeException('Invalid bounded DNS result.');
        }
        foreach ($addresses as $address) {
            if (! is_string($address) || ! filter_var($address, FILTER_VALIDATE_IP)) {
                throw new \RuntimeException('Invalid DNS address.');
            }
        }

        return array_values(array_unique($addresses));
    }
}
