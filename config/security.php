<?php

return [
    'enabled' => env('SECURITY_ENABLED', true),
    'mode' => env('SECURITY_MODE', 'monitor'),
    'runtime' => ['connection' => null], // Pin a central/autonomous connection when using tenant or host transactions.
    'emergency_disable' => env('SECURITY_EMERGENCY_DISABLE', false),
    'middleware' => true,
    'identity_middleware' => true,
    'identity' => ['resolve_public_users' => false],
    'cache_store' => env('SECURITY_CACHE_STORE', 'file'),
    'prefix' => 'shield:v1:',
    'failure' => 'open', // 'closed' returns 503 on inspection infrastructure failures.
    'application' => env('APP_NAME', 'laravel'),
    'except' => [],
    'limits' => ['body_bytes' => 1048576, 'inspect_bytes' => 32768, 'path_bytes' => 4096, 'parameters' => 200, 'json_depth' => 32, 'headers' => 100, 'header_bytes' => 16384],
    'api' => ['json_max_bytes' => 32768, 'json_max_nodes' => 2000, 'version_header' => 'X-API-Version', 'idempotency' => ['connection' => null, 'max_records' => 100000, 'seconds' => 86400]],
    'webhooks' => ['providers' => []],
    'hosts' => [], // Exact names or fnmatch patterns; independent of trusted proxy headers.
    'methods' => ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    'content_types' => ['application/json', 'application/x-www-form-urlencoded', 'multipart/form-data', 'text/plain', 'application/graphql'],
    'detectors' => [], // Additional Detector class names; built-ins always registered unless disabled below.
    'disabled_rules' => [],
    'weights' => [],
    'scoring' => ['immediate_confidence' => .9, 'rules' => []],
    'thresholds' => ['monitor' => 25, 'limit' => 50, 'block' => 75],
    'policies' => [], // fnmatch path => ['mode'=>'protect', 'rate'=>60, 'window'=>60, 'methods'=>[...] ]
    'protected' => ['exceptions' => ['/.well-known/acme-challenge/*', '/.well-known/security.txt'], 'paths' => [], 'directories' => ['app', 'config', 'database', 'vendor', 'storage', 'bootstrap', 'tests', 'node_modules', '.git', '.svn'], 'filenames' => ['composer.json', 'composer.lock', 'artisan', 'phpunit.xml', 'dockerfile', 'docker-compose.yml', 'web.config', 'id_rsa', 'credentials'], 'debug_paths' => ['/_ignition/*', '/_debugbar/*', '/phpinfo.php', '/server-status'], 'archive_patterns' => ['*/backup*.zip', '*/backup*.tar*', '*/database*.gz', '*/dump*.zip'], 'extensions' => ['sql', 'sqlite', 'sqlite3', 'pem', 'key', 'bak', 'backup', 'old', 'swp', 'log', 'php', 'phtml', 'phar', 'tmp', 'ini']],
    'firewall' => ['trusted' => [], 'blocked' => [], 'auto_block' => false, 'violations' => 5, 'duration' => 900],
    'rate' => ['enabled' => true, 'ip_attempts' => 300, 'attempts' => 120, 'window' => 60, 'ip_windows' => [], 'windows' => [], 'profiles' => [], 'subjects_per_shard' => 256, 'max_events' => 1024],
    'behaviour' => ['window' => 300, 'failures' => 15, 'not_found' => 30],
    'uploads' => ['enabled' => true, 'max_files' => 10, 'max_bytes' => 10485760, 'max_total_bytes' => 52428800, 'timeout' => 10, 'concurrency' => 2, 'image_pixels' => 8000000, 'allowed' => ['jpg' => ['image/jpeg'], 'jpeg' => ['image/jpeg'], 'png' => ['image/png'], 'pdf' => ['application/pdf']], 'archive_entries' => 1000, 'archive_bytes' => 104857600, 'archive_entry_bytes' => 10485760, 'archive_ratio' => 100, 'scanner_required' => false, 'scanner_failure' => 'manual_review', 'pdf' => ['binary' => env('SECURITY_PDF_BINARY', '/usr/bin/qpdf'), 'binary_sha256' => env('SECURITY_PDF_BINARY_SHA256'), 'max_objects' => 1000, 'max_pages' => 100, 'max_decoded_bytes' => 524288], 'clamav' => ['enabled' => false, 'endpoint' => 'unix:///var/run/clamav/clamd.ctl']],
    'response' => ['headers' => ['X-Content-Type-Options' => 'nosniff', 'Referrer-Policy' => 'strict-origin-when-cross-origin', 'X-Frame-Options' => 'SAMEORIGIN'], 'overwrite' => false, 'inspect' => false, 'max_bytes' => 32768, 'inspect_except' => [], 'audit' => false, 'remove_headers' => [], 'csp' => ['enabled' => false, 'report_only' => true, 'directives' => ['default-src' => ["'self'"], 'base-uri' => ["'self'"], 'frame-ancestors' => ["'self'"]], 'nonce_source' => 'request', 'nonce_attribute' => '_security_csp_nonce'], 'hsts' => ['enabled' => false, 'max_age' => 31536000, 'include_subdomains' => false, 'preload' => false], 'sensitive_cache' => ['enabled' => false, 'paths' => [], 'overwrite' => false]],
    'quarantine' => ['enabled' => false, 'io_concurrency' => 2, 'path' => null, 'connection' => null, 'max_file_bytes' => 10485760, 'max_records' => 1000, 'max_stored_bytes' => 1073741824, 'max_tenant_records' => 100, 'max_tenant_bytes' => 268435456, 'retention_days' => 30, 'approval_seconds' => 86400, 'policy_version' => 1, 'schedule' => ['scan' => false, 'prune' => false, 'scan_frequency' => 'everyFiveMinutes', 'prune_frequency' => 'daily']],
    'incidents' => ['database_connection' => null, 'driver' => 'log', 'queue' => false, 'connection' => null, 'queue_name' => 'security', 'retention_days' => 30, 'retention_mode' => 'delete', 'legacy_grace_days' => 1, 'schedule_prune' => false, 'archive' => ['enabled' => false, 'path' => null, 'max_records' => 1024, 'max_tenant_records' => 256, 'max_bytes' => 1073741824, 'retention_days' => 90, 'schedule_prune' => false], 'exports' => ['enabled' => false, 'path' => null, 'queue_connection' => null, 'queue' => 'security', 'schedule_prune' => false]],
    'privacy' => ['ip' => 'hash', 'key' => env('APP_KEY'), 'redact' => ['password', 'secret', 'token', 'authorization', 'cookie', 'otp', 'credit', 'card', 'session', 'api_key', 'private_key']],
    'notifications' => ['enabled' => false, 'mail' => [], 'webhooks' => [], 'cooldown' => 300, 'minimum_score' => 75],
    'dashboard' => ['enabled' => false, 'prefix' => 'security-shield', 'middleware' => ['web', 'auth'], 'gate' => 'viewSecurityShield', 'incident_manage_gate' => 'manageSecurityIncidents', 'incident_export_gate' => 'exportSecurityIncidents', 'incident_assign_gate' => 'assignSecurityIncidents'],
    'integrity' => ['paths' => ['app', 'config', 'routes'], 'exclude' => ['vendor', 'storage', 'bootstrap/cache', '.git'], 'max_files' => 20000, 'max_bytes' => 20971520],
    'outgoing' => ['enabled' => false, 'laravel_macro' => false, 'allow' => [], 'deny' => [], 'timeout' => 10, 'connect_timeout' => 3, 'read_timeout' => 5, 'max_bytes' => 2097152, 'request_max_bytes' => 1048576, 'redirects' => 0, 'ca_bundle' => null, 'metrics' => ['enabled' => false]],
    'central' => ['enabled' => false, 'url' => null, 'token' => null, 'public_key' => null],
];
