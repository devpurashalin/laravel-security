<?php

// Fixed resource-limited launcher. The replacement process inherits limits and
// has no application environment. This is isolation, not a native-code sandbox.
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
set_error_handler(static function (): never {
    throw new RuntimeException('PDF worker configuration failed.');
});
try {
    $binary = $argv[1] ?? '';
    $path = $argv[2] ?? '';
    $expected = $argv[3] ?? '';
    $operation = $argv[4] ?? '';
    if (PHP_OS_FAMILY !== 'Linux' || ! function_exists('posix_setrlimit') || ! function_exists('pcntl_exec') || ! defined('POSIX_RLIMIT_AS') || ! is_file($binary) || ! is_executable($binary) || ! str_starts_with($binary, '/') || ! in_array($operation, ['version', 'check', 'json'], true)) {
        exit(70);
    }
    if ($operation !== 'version' && (! str_starts_with($path, '/') || strlen($path) > 4096 || ! is_file($path) || is_link($path) || filesize($path) > 104857600)) {
        exit(70);
    }
    if (! preg_match('/^[a-f0-9]{64}$/D', $expected) || is_link($binary) || filesize($binary) > 67108864 || ! hash_equals($expected, hash_file('sha256', $binary))) {
        exit(70);
    }
    foreach ([[POSIX_RLIMIT_AS, 268435456], [POSIX_RLIMIT_CPU, 2], [POSIX_RLIMIT_CORE, 0], [POSIX_RLIMIT_FSIZE, 0], [POSIX_RLIMIT_NOFILE, 32]] as [$resource, $limit]) {
        if (! posix_setrlimit($resource, $limit, $limit)) {
            exit(70);
        }
    }
    $arguments = match ($operation) {
        'version' => ['--version'],
        'check' => ['--suppress-recovery', '--check', $path],
        'json' => ['--suppress-recovery', '--json=2', '--json-key=qpdf', '--json-key=pages', '--json-stream-data=inline', '--decode-level=generalized', $path],
    };
    pcntl_exec($binary, $arguments, ['LANG' => 'C', 'LC_ALL' => 'C']);
} catch (Throwable) {
    // Never emit native input paths, private object content or host arguments.
}
exit(70);
