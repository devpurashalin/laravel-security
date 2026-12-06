<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Files;

use DevpuraShalin\Security\Services\PrivateExportWorkspace;

/** Local private POSIX storage. No public disk, caller filename or URL is used. */
final class PrivateQuarantineDisk
{
    private const MAGIC = 'SHIELDQ1';

    private const CHUNK = 65536;

    private string $root;

    public function __construct(?string $root = null)
    {
        $root ??= config('security.quarantine.path') ?? storage_path('app/security-quarantine');
        if (DIRECTORY_SEPARATOR !== '/' || $root === '' || strlen($root) > 4096 || ! str_starts_with($root, '/') || preg_match('~(?:^|/)\.\.?(?:/|$)|[\x00-\x1f\x7f\\\\]~', $root)) {
            throw new \InvalidArgumentException('Quarantine requires a canonical private local directory.');
        }
        $this->io(function () use ($root): void {
            $this->notPublic($root);
            $this->directory($root);
            $canonical = realpath($root);
            if ($canonical === false) {
                throw new \RuntimeException('Quarantine root is unavailable.');
            }
            $this->notPublic($canonical);
            $this->root = $canonical;
        });
    }

    public function storedSize(int $bytes): int
    {
        if ($bytes < 0 || $bytes > 104857600) {
            throw new \InvalidArgumentException('Invalid quarantine byte budget.');
        }

        return strlen(self::MAGIC) + 24 + $bytes + max(1, intdiv($bytes + self::CHUNK - 1, self::CHUNK)) * 21;
    }

    /** Stable canonical-root binding without disclosing the private filesystem path. */
    public function storageIdentity(): string
    {
        return hash('sha256', $this->root);
    }

    /** @return array{digest: string, stored_bytes: int} */
    public function write(string $scope, string $id, #[\SensitiveParameter] mixed $input, #[\SensitiveParameter] string $key, string $associatedData, int $bytes, float $deadline): array
    {
        $this->crypto($key, $associatedData);
        $expected = $this->storedSize($bytes);

        return $this->io(function () use ($scope, $id, $input, $key, $associatedData, $bytes, $deadline, $expected): array {
            if (! is_resource($input) || ! is_finite($deadline)) {
                throw new \InvalidArgumentException('Invalid quarantine input stream.');
            }
            $path = $this->path($scope, $id);
            $output = fopen($path, 'x+b');
            if ($output === false) {
                throw new \RuntimeException('Cannot create private quarantine object.');
            }
            $state = null;
            try {
                if (! chmod($path, 0600) || ! flock($output, LOCK_EX | LOCK_NB)) {
                    throw new \RuntimeException('Cannot secure quarantine object.');
                }
                [$state, $header] = sodium_crypto_secretstream_xchacha20poly1305_init_push($key);
                $written = $this->writeAll($output, self::MAGIC.$header);
                $hash = hash_init('sha256');
                $read = 0;
                $index = 0;
                do {
                    $this->deadline($deadline);
                    $chunk = $this->readExact($input, min(self::CHUNK, $bytes - $read));
                    $read += strlen($chunk);
                    hash_update($hash, $chunk);
                    $tag = $read === $bytes ? SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL : SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE;
                    $ciphertext = sodium_crypto_secretstream_xchacha20poly1305_push($state, $chunk, $associatedData.':'.$index++, $tag);
                    $written += $this->writeAll($output, pack('N', strlen($ciphertext)).$ciphertext);
                } while ($read < $bytes);
                if (fread($input, 1) !== '' || $written !== $expected || ! fflush($output) || ! fsync($output)) {
                    throw new \RuntimeException('Quarantine input changed or persistence failed.');
                }
                $this->deadline($deadline);

                return ['digest' => hash_final($hash), 'stored_bytes' => $written];
            } finally {
                if (is_string($state)) {
                    sodium_memzero($state);
                }
                fclose($output);
            }
        });
    }

    /** @return array{stream: resource, path: string, digest: string, lock: resource|null} */
    public function decrypt(string $scope, string $id, #[\SensitiveParameter] string $key, string $associatedData, int $bytes, float $deadline, bool $anonymous = false): array
    {
        $this->crypto($key, $associatedData);
        $expected = $this->storedSize($bytes);

        return $this->io(function () use ($scope, $id, $key, $associatedData, $bytes, $deadline, $expected, $anonymous): array {
            $path = $this->path($scope, $id);
            $plain = $this->path($scope, $id, true);
            if (is_link($path) || is_link($plain)) {
                throw new \RuntimeException('Quarantine symbolic links are forbidden.');
            }
            $input = fopen($path, 'rb');
            if ($input === false) {
                throw new \RuntimeException('Quarantine object is missing.');
            }
            $output = null;
            $state = null;
            $complete = false;
            try {
                $stat = fstat($input);
                if ($stat === false || ($stat['mode'] & 0170000) !== 0100000 || $stat['size'] !== $expected || ! flock($input, LOCK_SH | LOCK_NB)) {
                    throw new \RuntimeException('Quarantine object has invalid storage metadata.');
                }
                $output = $anonymous ? PrivateExportWorkspace::open() : fopen($plain, 'x+b');
                if ($output === false || (! $anonymous && ! chmod($plain, 0600)) || ! flock($output, LOCK_EX | LOCK_NB)) {
                    throw new \RuntimeException('Quarantine working object is busy or unavailable.');
                }
                if ($this->readExact($input, strlen(self::MAGIC)) !== self::MAGIC) {
                    throw new \RuntimeException('Invalid quarantine format.');
                }
                $state = sodium_crypto_secretstream_xchacha20poly1305_init_pull($this->readExact($input, 24), $key);
                $read = 0;
                $index = 0;
                $hash = hash_init('sha256');
                do {
                    $this->deadline($deadline);
                    $length = unpack('Nlength', $this->readExact($input, 4))['length'];
                    if ($length < 17 || $length > self::CHUNK + 17) {
                        throw new \RuntimeException('Invalid quarantine chunk bound.');
                    }
                    $decoded = sodium_crypto_secretstream_xchacha20poly1305_pull($state, $this->readExact($input, $length), $associatedData.':'.$index++);
                    if ($decoded === false) {
                        throw new \RuntimeException('Quarantine authentication failed.');
                    }
                    [$chunk, $tag] = $decoded;
                    $read += strlen($chunk);
                    if ($read > $bytes || ! in_array($tag, [SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE, SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL], true)) {
                        throw new \RuntimeException('Invalid quarantine plaintext bound.');
                    }
                    hash_update($hash, $chunk);
                    $this->writeAll($output, $chunk);
                } while ($tag !== SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL);
                if ($read !== $bytes || fread($input, 1) !== '' || ! fflush($output)) {
                    throw new \RuntimeException('Quarantine object is truncated or has trailing data.');
                }
                // Keep a shared lock while inspection/download owns the plaintext.
                if (! rewind($output) || ! flock($output, LOCK_SH)) {
                    throw new \RuntimeException('Cannot prepare private quarantine reader.');
                }
                $complete = true;

                return ['stream' => $output, 'path' => $anonymous ? '' : $plain, 'digest' => hash_final($hash), 'lock' => $anonymous ? $input : null];
            } finally {
                if (! $anonymous || ! $complete) {
                    fclose($input);
                }
                if (is_string($state)) {
                    sodium_memzero($state);
                }
                if (! $complete && is_resource($output)) {
                    fclose($output);
                    if (! $anonymous) {
                        unlink($plain);
                    }
                }
            }
        });
    }

    /** Anonymous readers retain a shared ciphertext lock until their private descriptor closes. */
    public function closeAnonymous(#[\SensitiveParameter] array $opened): void
    {
        foreach (['stream', 'lock'] as $field) {
            if (is_resource($opened[$field] ?? null)) {
                fclose($opened[$field]);
            }
        }
    }

    public function closeWorking(string $scope, string $id, #[\SensitiveParameter] mixed $stream): void
    {
        $this->io(function () use ($scope, $id, $stream): void {
            $path = $this->path($scope, $id, true);
            $before = is_file($path) && ! is_link($path) ? lstat($path) : false;
            $owned = is_resource($stream) ? fstat($stream) : false;
            if ($before === false || $owned === false || $before['ino'] !== $owned['ino'] || $before['dev'] !== $owned['dev']) {
                throw new \RuntimeException('Private quarantine reader ownership changed.');
            }
            // Unlink while still holding our lock, then close the private descriptor.
            if (! unlink($path)) {
                throw new \RuntimeException('Cannot remove private quarantine working object.');
            }
            fclose($stream);
        });
    }

    /** A lock held by an active writer/reader prevents automatic cleanup. */
    public function cleanWorking(string $scope, string $id): bool
    {
        return $this->io(function () use ($scope, $id): bool {
            $path = $this->path($scope, $id, true);
            if (! file_exists($path) && ! is_link($path)) {
                return true;
            }
            if (is_link($path) || ! is_file($path)) {
                throw new \RuntimeException('Unsafe quarantine working target.');
            }
            $stream = fopen($path, 'rb');
            if ($stream === false) {
                throw new \RuntimeException('Cannot examine quarantine workspace.');
            }
            try {
                if (! flock($stream, LOCK_EX | LOCK_NB)) {
                    return false;
                }
                if (! unlink($path)) {
                    throw new \RuntimeException('Cannot clean abandoned quarantine workspace.');
                }

                return true;
            } finally {
                fclose($stream);
            }
        });
    }

    /** A lock held by an active writer/reader prevents automatic cleanup. */
    public function remove(string $scope, string $id): bool
    {
        return $this->io(function () use ($scope, $id): bool {
            $held = [];
            try {
                foreach ([true, false] as $working) {
                    $path = $this->path($scope, $id, $working);
                    if (! file_exists($path) && ! is_link($path)) {
                        continue;
                    }
                    if (is_link($path) || ! is_file($path)) {
                        throw new \RuntimeException('Unsafe quarantine cleanup target.');
                    }
                    $stream = fopen($path, 'rb');
                    if ($stream === false || ! flock($stream, LOCK_EX | LOCK_NB)) {
                        if (is_resource($stream)) {
                            fclose($stream);
                        }

                        return false;
                    }
                    $held[] = [$path, $stream];
                }
                foreach ($held as [$path, $stream]) {
                    if (! unlink($path)) {
                        throw new \RuntimeException('Quarantine deletion failed.');
                    }
                }

                return true;
            } finally {
                foreach ($held as [$path, $stream]) {
                    fclose($stream);
                }
            }
        });
    }

    /** Archive publication also needs the new directory entries acknowledged by the filesystem. */
    public function syncDirectory(string $scope): void
    {
        $this->io(function () use ($scope): void {
            $directory = $this->scopeDirectory($scope);
            foreach ([$directory, $this->root, dirname($this->root)] as $path) {
                $stream = fopen($path, 'r');
                if ($stream === false) {
                    throw new \RuntimeException('Cannot open private storage directory for synchronization.');
                }
                try {
                    if (! fsync($stream)) {
                        throw new \RuntimeException('Private storage directory synchronization failed.');
                    }
                } finally {
                    fclose($stream);
                }
            }
        });
    }

    private function path(string $scope, string $id, bool $working = false): string
    {
        if (! preg_match('/^[a-f0-9]{32}$/D', $id)) {
            throw new \InvalidArgumentException('Invalid quarantine storage identity.');
        }

        return $this->scopeDirectory($scope).'/'.$id.($working ? '.working' : '.qsf');
    }

    private function scopeDirectory(string $scope): string
    {
        if (! preg_match('/^[a-f0-9]{64}$/D', $scope)) {
            throw new \InvalidArgumentException('Invalid quarantine storage identity.');
        }
        $this->directory($this->root);
        $directory = $this->root.'/'.$scope;
        $this->directory($directory);

        return $directory;
    }

    private function directory(string $path): void
    {
        clearstatcache(true, $path);
        if (! is_dir($path)) {
            try {
                if (! mkdir($path, 0700, true)) {
                    throw new \RuntimeException('Cannot create private quarantine directory.');
                }
            } catch (\Throwable $error) {
                if (! is_dir($path)) {
                    throw $error;
                }
            }
        }
        $permissions = fileperms($path);
        if (is_link($path) || $permissions === false || ($permissions & 0077) !== 0 || ! is_readable($path) || ! is_writable($path)) {
            throw new \RuntimeException('Quarantine directory is not private.');
        }
    }

    private function notPublic(string $path): void
    {
        $roots = [public_path(), storage_path('app/public')];
        foreach (config('filesystems.disks', []) as $disk) {
            if (is_array($disk) && ($disk['driver'] ?? null) === 'local' && ($disk['visibility'] ?? null) === 'public' && is_string($disk['root'] ?? null)) {
                $roots[] = $disk['root'];
            }
        }
        foreach ($roots as $root) {
            foreach (array_filter([$root, realpath($root)]) as $candidate) {
                $candidate = strtolower(rtrim($candidate, '/'));
                $normalized = strtolower(rtrim($path, '/'));
                if ($candidate === '' || $normalized === $candidate || str_starts_with($normalized, $candidate.'/')) {
                    throw new \InvalidArgumentException('Quarantine cannot use a public storage location.');
                }
            }
        }
    }

    private function crypto(#[\SensitiveParameter] string $key, string $associatedData): void
    {
        if (! extension_loaded('sodium') || strlen($key) !== 32 || strlen($associatedData) > 512) {
            throw new \RuntimeException('Quarantine authenticated encryption is unavailable.');
        }
    }

    private function deadline(float $deadline): void
    {
        if (! is_finite($deadline) || hrtime(true) / 1e9 >= $deadline) {
            throw new \RuntimeException('Quarantine I/O deadline expired.');
        }
    }

    private function readExact(#[\SensitiveParameter] mixed $stream, int $length): string
    {
        $bytes = '';
        while (strlen($bytes) < $length) {
            $chunk = fread($stream, $length - strlen($bytes));
            if ($chunk === false || $chunk === '') {
                throw new \RuntimeException('Quarantine stream ended unexpectedly.');
            }
            $bytes .= $chunk;
        }

        return $bytes;
    }

    private function writeAll(#[\SensitiveParameter] mixed $stream, #[\SensitiveParameter] string $bytes): int
    {
        $offset = 0;
        while ($offset < strlen($bytes)) {
            $written = fwrite($stream, substr($bytes, $offset));
            if ($written === false || $written === 0) {
                throw new \RuntimeException('Quarantine persistence failed.');
            }
            $offset += $written;
        }

        return $offset;
    }

    /**
     * @template T
     *
     * @param  callable(): T  $operation
     * @return T
     */
    private function io(#[\SensitiveParameter] callable $operation): mixed
    {
        set_error_handler(static function (): never {
            throw new \RuntimeException('Private quarantine I/O failed.');
        });
        try {
            return $operation();
        } catch (\Throwable) {
            // No native I/O/crypto exception, captured callback or previous cause
            // crosses the storage boundary with paths, key state or plaintext.
            throw new \RuntimeException('Private quarantine operation failed.');
        } finally {
            restore_error_handler();
        }
    }
}
