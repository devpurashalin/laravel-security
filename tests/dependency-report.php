<?php

use Composer\InstalledVersions;

require __DIR__.'/../vendor/autoload.php';
$packages = [];
foreach (['laravel/framework', 'orchestra/testbench', 'orchestra/testbench-core', 'phpunit/phpunit', 'symfony/http-foundation', 'symfony/process', 'larastan/larastan', 'laravel/pint'] as $name) {
    $metadata = json_decode(file_get_contents(__DIR__.'/../vendor/'.$name.'/composer.json'), true, 512, JSON_THROW_ON_ERROR);
    $packages[$name] = ['version' => InstalledVersions::getPrettyVersion($name), 'php' => $metadata['require']['php'] ?? null, 'requires' => $metadata['require'] ?? []];
}
echo json_encode(['php' => PHP_VERSION, 'os' => PHP_OS_FAMILY, 'packages' => $packages], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)."\n";
