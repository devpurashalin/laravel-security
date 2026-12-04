<?php

// Resolve against the real running PHP version; never fake platform requirements.
$framework = $argv[1] ?? '';
if (! in_array($framework, ['12', '13'], true)) {
    throw new InvalidArgumentException('Expected Laravel 12 or 13.');
}
$file = __DIR__.'/../composer.json';
$data = json_decode(file_get_contents($file), true, 512, JSON_THROW_ON_ERROR);
$data['require-dev']['laravel/framework'] = '^'.$framework.'.0';
$data['require-dev']['orchestra/testbench'] = $framework === '12' ? '^10.0' : '^11.0';
$data['require-dev']['phpunit/phpunit'] = $framework === '12' ? '^11.5' : '^12.0';
file_put_contents($file, json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)."\n");
