<?php

use DevpuraShalin\Security\Contracts\QuarantineStore;
use DevpuraShalin\Security\Contracts\RuntimeModeStore;
use DevpuraShalin\Security\Files\UploadInspector;
use DevpuraShalin\Security\Firewall\Firewall;
use DevpuraShalin\Security\Services\DatabaseRuntimeModeStore;
use DevpuraShalin\Security\Services\State;
use DevpuraShalin\Security\Tests\Fixtures\PdfDocument;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\File\UploadedFile;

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

// Verify durable management and recovery in the real host, with its generated APP_KEY.
$firewall = $app->make(Firewall::class);
$state = $app->make(State::class);
$firewall->block('ip', '198.51.100.50', 0, null, 'disposable installation verification');
try {
    $state->cache()->forget($state->key('firewall:v2:snapshot'));
    if (! $firewall->restricted('ip', '198.51.100.50')) {
        throw new RuntimeException('Durable restriction did not survive snapshot eviction.');
    }
} finally {
    $firewall->unblock('ip', '198.51.100.50');
}
echo "Fresh installation durable firewall smoke check passed.\n";

$app['config']->set('security.mode', 'monitor');
$state->setMode('protect');
try {
    $state->cache()->forget($app->make(DatabaseRuntimeModeStore::class)->cacheKey());
    if ($app->make(State::class)->mode() !== 'protect') {
        throw new RuntimeException('Durable runtime mode did not survive snapshot eviction.');
    }
    $request = Request::create('https://localhost/.env');
    $response = $kernel->handle($request);
    if ($response->getStatusCode() !== 403) {
        throw new RuntimeException('Recovered Protect mode did not enforce in the actual host.');
    }
    $kernel->terminate($request, $response);
} finally {
    $app->make(RuntimeModeStore::class)->change(null, 'installation-verifier');
}
echo "Fresh installation durable mode recovery and enforcement passed.\n";

// Exercise discovery, the new migration and authenticated private storage using
// the host's real generated encryption key, rather than a mocked container.
$app['config']->set('security.quarantine.enabled', true);
$app['config']->set('security.uploads.allowed', ['txt' => ['text/plain']]);
$quarantine = $app->make(QuarantineStore::class);
$input = tempnam(sys_get_temp_dir(), 'shield-install-upload-');
try {
    file_put_contents($input, 'Controlled fresh-host private file.');
    $upload = new UploadedFile($input, 'private-fixture.txt', null, UPLOAD_ERR_OK, true);
    $record = $quarantine->stage($upload, 'installation-tenant', 'installation-verifier');
    if ($record['status'] !== 'pending' || $record['releasable']) {
        throw new RuntimeException('Fresh quarantine capture did not remain pending.');
    }
    $result = $quarantine->inspect($record['id'], 'installation-tenant', 'installation-verifier');
    if ($result['status'] !== 'approved' || ! $result['releasable'] || $quarantine->find($record['id'], 'foreign-tenant') !== null) {
        throw new RuntimeException('Fresh quarantine inspection or tenant isolation failed.');
    }
    $reader = $quarantine->openApproved($record['id'], 'installation-tenant', 'installation-verifier');
    try {
        if (stream_get_contents($reader->stream()) !== 'Controlled fresh-host private file.') {
            throw new RuntimeException('Fresh quarantine private release changed content.');
        }
    } finally {
        $reader->close();
    }
    $app['db']->table('security_quarantine')->where('id', $record['id'])->update(['expires' => 0]);
    if ($quarantine->prune(1, 'installation-tenant') !== 1) {
        throw new RuntimeException('Fresh quarantine retention cleanup failed.');
    }
} finally {
    unlink($input);
}
echo "Fresh installation encrypted quarantine lifecycle and tenant isolation passed.\n";

if (! is_array($app['config']->get('security.uploads.pdf'))) {
    throw new RuntimeException('Fresh published configuration lacks the required PDF tool policy.');
}
require_once __DIR__.'/Fixtures/PdfDocument.php';
$documentInput = tempnam(sys_get_temp_dir(), 'shield-install-pdf-');
try {
    file_put_contents($documentInput, PdfDocument::bytes());
    $app['config']->set('security.uploads.allowed', ['pdf' => ['application/pdf']]);
    $app['config']->set('security.uploads.pdf.binary_sha256', null);
    $document = new UploadedFile($documentInput, 'controlled.pdf', null, UPLOAD_ERR_OK, true);
    $result = $app->make(UploadInspector::class)->inspect($document, hrtime(true) / 1e9 + 5);
    if ($result->status !== 'manual_review' || $result->scanner->status !== 'unavailable') {
        throw new RuntimeException('Fresh host approved a PDF without an explicitly trusted parser.');
    }
} finally {
    unlink($documentInput);
}
echo "Fresh installation published PDF policy and unapproved-tool failure passed.\n";
