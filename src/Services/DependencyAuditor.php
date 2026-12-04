<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\ProcessRunner;

final class DependencyAuditor
{
    public function __construct(private ProcessRunner $runner) {}

    public function audit(): array
    {
        $result = $this->runner->run(['composer', 'audit', '--locked', '--format=json', '--no-interaction'], base_path(), 120);
        $data = json_decode($result['output'], true, 512, JSON_THROW_ON_ERROR);
        if (! is_array($data) || ! array_key_exists('advisories', $data)) {
            throw new \RuntimeException('Composer audit did not return advisory results.');
        }

        return ['exit_code' => $result['exit_code'], 'results' => $data];
    }
}
