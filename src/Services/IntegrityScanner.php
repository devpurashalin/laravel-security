<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use Illuminate\Support\Facades\DB;

final class IntegrityScanner
{
    public function inventory(): array
    {
        $files = [];
        $base = realpath(base_path());
        foreach (config('security.integrity.paths') as $directory) {
            $path = realpath(base_path($directory));
            if (! $path || ! str_starts_with($path, $base.DIRECTORY_SEPARATOR) || ! is_dir($path)) {
                throw new \RuntimeException('Invalid integrity directory');
            }
            $iterator = new \RecursiveIteratorIterator(new \RecursiveCallbackFilterIterator(new \RecursiveDirectoryIterator($path, \FilesystemIterator::SKIP_DOTS), function ($file) use ($base) {
                if ($file->isLink()) {
                    return false;
                }
                $relative = substr($file->getPathname(), strlen($base) + 1);
                foreach (config('security.integrity.exclude') as $exclude) {
                    if ($relative === $exclude || str_starts_with($relative, $exclude.'/')) {
                        return false;
                    }
                }

                return true;
            }));
            foreach ($iterator as $file) {
                if (! $file->isFile()) {
                    continue;
                }
                if (count($files) >= config('security.integrity.max_files') || $file->getSize() > config('security.integrity.max_bytes')) {
                    throw new \RuntimeException('Integrity scan safety limit exceeded; baseline unchanged.');
                }
                $name = substr($file->getPathname(), strlen($base) + 1);
                $hash = hash_file('sha256', $file->getPathname());
                if ($hash === false) {
                    throw new \RuntimeException('Cannot hash integrity file');
                }
                $files[$name] = $hash;
            }
        }
        ksort($files);

        return $files;
    }

    public function baseline(): int
    {
        $files = $this->inventory();
        DB::transaction(function () use ($files) {
            DB::table('security_integrity_baselines')->delete();
            foreach ($files as $name => $hash) {
                DB::table('security_integrity_baselines')->insert(['path' => hash('sha256', $name), 'filename' => $name, 'hash' => $hash, 'created_at' => now()]);
            }
        });

        return count($files);
    }

    public function scan(): array
    {
        $baseline = DB::table('security_integrity_baselines')->pluck('hash', 'filename')->all();
        if (! $baseline) {
            throw new \RuntimeException('Approve an integrity baseline first.');
        }
        $current = $this->inventory();
        $changes = [];
        foreach ($current as $name => $hash) {
            if (! isset($baseline[$name])) {
                $changes[$name] = 'added';
            } elseif (! hash_equals($baseline[$name], $hash)) {
                $changes[$name] = 'modified';
            }
        }
        foreach (array_diff_key($baseline, $current) as $name => $hash) {
            $changes[$name] = 'deleted';
        }
        foreach ($changes as $name => $kind) {
            DB::table('security_integrity_changes')->insert(['path' => hash('sha256', $name), 'kind' => $kind, 'hash' => $current[$name] ?? null, 'created_at' => now()]);
        }

        return $changes;
    }
}
