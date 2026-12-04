<?php

use Illuminate\Contracts\Http\Kernel;
use Illuminate\Http\Request;

// Run against a disposable host app: php tests/installation.php /tmp/shield-fresh
$path = $argv[1] ?? throw new RuntimeException('Application path required');
require $path.'/vendor/autoload.php';
$app = require $path.'/bootstrap/app.php';
$kernel = $app->make(Kernel::class);
$kernel->bootstrap();
$app['config']->set('security.mode', 'protect');
foreach ([['/.env', 403], ['/', 200]] as [$uri,$expected]) {
    $request = Request::create('https://localhost'.$uri);
    $response = $kernel->handle($request);
    if ($response->getStatusCode() !== $expected) {
        throw new RuntimeException($uri.' expected '.$expected.' received '.$response->getStatusCode());
    }
    if (! $response->headers->has('X-Content-Type-Options')) {
        throw new RuntimeException('Middleware header missing');
    }
    $kernel->terminate($request, $response);
}
echo "Fresh installation middleware smoke check passed.\n";
