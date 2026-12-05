<?php

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

use DevpuraShalin\Security\Http\DnsRecordCollector;

// Fixed, isolated worker: does not bootstrap Laravel or read application credentials.
require __DIR__.'/../src/Http/DnsRecordCollector.php';
set_error_handler(static function (int $severity, string $message): never {
    throw new ErrorException('DNS operation emitted a warning.', 0, $severity);
});
try {
    $addresses = (new DnsRecordCollector)->collect($argv[1] ?? '', static fn (string $host) => dns_get_record($host, DNS_A | DNS_AAAA | DNS_CNAME));
    echo json_encode($addresses, JSON_THROW_ON_ERROR);
} catch (Throwable $error) {
    fwrite(STDERR, 'DNS resolution failed: '.$error::class."\n");
    exit(1);
}
