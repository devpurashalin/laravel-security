<?php

// Creates only a disposable directory and installs the source through Composer discovery.
$source = realpath($argv[1] ?? __DIR__.'/..');
$version = $argv[2] ?? '13';
if (! $source || ! in_array($version, ['12', '13'], true)) {
    throw new RuntimeException('Invalid source/framework.');
}
$target = sys_get_temp_dir().'/shield-install-'.bin2hex(random_bytes(6));
$run = function (array $command, string $directory) {
    $process = proc_open($command, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes, $directory);
    if (! is_resource($process)) {
        throw new RuntimeException('Could not start installation check.');
    }
    fpassthru($pipes[1]);
    fclose($pipes[1]);
    if (proc_close($process) !== 0) {
        throw new RuntimeException('Installation check failed.');
    }
};
$run(['composer', 'create-project', 'laravel/laravel', $target, $version.'.*', '--no-interaction', '--no-scripts'], $source);
$manifest = json_decode(file_get_contents($target.'/composer.json'), true, 512, JSON_THROW_ON_ERROR);
$manifest['repositories'] = [['type' => 'path', 'url' => $source, 'options' => ['symlink' => true]]];
$manifest['require']['devpurashalin/laravel-security'] = '@dev';
file_put_contents($target.'/composer.json', json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
copy($target.'/.env.example', $target.'/.env');
touch($target.'/database/database.sqlite');
$run(['composer', 'update', 'devpurashalin/laravel-security', '--with-all-dependencies', '--no-interaction', '--prefer-dist'], $target);
$run(['php', 'artisan', 'key:generate'], $target);
foreach ([['security:install', '--no-interaction'], ['security:install', '--no-interaction'], ['migrate', '--force'], ['config:cache'], ['route:cache'], ['security:status', '--json']] as $arguments) {
    $run(array_merge(['php', 'artisan'], $arguments), $target);
}
$run(['php', $source.'/tests/installation.php', $target], $target);
