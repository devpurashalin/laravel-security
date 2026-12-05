# File inspection and private quarantine

See the [internal file-security review](file-security-review.md) for tested threat boundaries and remaining qualification limits.

Upload inspection runs before host request handling. It bounds file count, tree traversal, actual streamed bytes, total bytes, elapsed time and shared processing permits. It checks canonical names, extension/MIME/signature agreement and executable indicators. JPEG, PNG, GIF and WebP decoding runs in a separate PHP process with a 64 MiB memory limit and a bounded deadline. Install GD for image decoding and ZIP for ZIP inspection. Missing required inspection capability fails closed in Protect mode.

ZIP inspection never extracts entries. It checks actual decompressed bytes, CRC, entry count, compression ratio, paths, duplicate names, Unix file types, encryption, nested archives and executable/active content. Unsupported archive formats are rejected. PDF checks currently cover signatures and bounded active-content/encryption indicators; they do **not** constitute complete structural PDF validation or content disarm. Do not treat an approved PDF as exploit-free.

## Optional antivirus

Enable `security.uploads.clamav.enabled` and set `endpoint` to a local Unix socket or numeric loopback TCP endpoint. Remote destinations are refused. The INSTREAM adapter bounds input, reply size and the entire operation deadline. Keep ClamAV definitions current operationally; the adapter does not download definitions or launch a daemon. A clean verdict means only that this engine accepted these bytes under its current definitions and limits.

Alternatively bind `Contracts\FileScanner`. Its `scan` method receives a stream, a byte limit and remaining seconds and returns `Data\FileScanResult`. The existing `Contracts\UploadScanner` adapter remains supported. Scanner diagnostic text and malware names are not persisted. A configured provider returning `unscanned` cannot approve a file.

Enabling either provider invalidates an earlier unscanned approval. Increment `security.quarantine.policy_version` whenever custom scanner code or its policy changes so older clean receipts require reinspection too.

`scanner_required=true` requires a clean scanner verdict. `scanner_failure=manual_review` (default) or `reject` both prevent approval when scanning is unavailable. Protect returns a control-unavailable response rather than labeling infrastructure failure as malware or automatically restricting an innocent IP. Monitor remains report-only and does not make host upload storage safe automatically.

## Explicit private storage API

Quarantine is disabled by default. Enable `security.quarantine.enabled`, run package migrations and configure a **private POSIX local path**. The default is `storage/app/security-quarantine`. Never expose this directory through a web-server alias, storage link, backup portal or public filesystem disk. The implementation rejects known public roots, symlinks and permissive directory modes; deployment aliases outside Laravel's knowledge remain the operator's responsibility.

Quarantine requires Sodium. Objects use authenticated secret-stream encryption with per-object keys wrapped by Laravel's application key. Directories are 0700 and files 0600. Preserve application encryption keys securely for retained objects; key rotation and backup restoration must preserve the keys needed to decrypt wrapped object keys and receipts. Database access alone must not grant access to the host's encryption keys or private files.

`Contracts\QuarantineStore` is a trusted application/worker API:

```php
$store = app(\DevpuraShalin\Security\Contracts\QuarantineStore::class);
$pending = $store->stage($uploadedFile, $trustedTenantId, 'worker:ingest');
$result = $store->inspect($pending['id'], $trustedTenantId, 'worker:scan');
```

Staging is explicit; middleware does not silently copy every host upload. `pending`, `rejected` and `manual_review` records cannot be released. Inspection must approve the immutable bytes under the current policy. Release checks an authenticated receipt, policy fingerprint and approval age, authenticates the entire stored object, and commits an audit before exposing a reader. There is no manual malware-approval override. Review supports only `reject` and `rescan`.

For HTTP boundaries use `Files\QuarantineManager`, which resolves tenants through the trusted resolver and Laravel's current authenticated user. Define `submitSecurityQuarantine($user, $tenant)` and `manageSecurityQuarantine($user, $operation, $tenant)` gates. Access is denied by default. The latter gate receives `list`, `view`, `inspect`, `reject`, `rescan` or `release`; grant each deliberately. Do not feed request headers, query parameters or form fields directly into the trusted store's tenant argument.

`QuarantineManager::release($id, $request)` returns an opaque attachment with no-store, nosniff and sandbox headers. The package supplies this boundary API; it does not currently register a quarantine management dashboard. Host response/network timeouts remain necessary. SDK consumers of `openApproved` must close the returned `QuarantineFile` in `finally`; never serialize the reader or expose its internal inspection path.

The database is authoritative for global and per-tenant record/byte quotas and ownership leases. One locked working plaintext copy per object and shared I/O permits bound active copies. A crashed staging operation retains its quota until safe pruning; cleanup cannot remove an actively locked object. Configure `security.quarantine.connection` as an autonomous central connection if the host wraps requests in transactions. Mutations refuse to join an outer transaction.

## Maintenance

`security:quarantine-list`, `quarantine-inspect`, `quarantine-reject`, `quarantine-rescan` and `quarantine-prune` support bounded metadata-only JSON output. Individual actions require `--tenant`; application-wide batch maintenance requires explicit `--all-tenants`. Mutations require confirmation or `--force`. Inspection infrastructure failures return a nonzero exit code even under the reject policy. There is no CLI command that writes private file bodies into logs.

Scheduled scan/prune are independently opt-in under `security.quarantine.schedule`. Frequencies are limited to `everyMinute`, `everyFiveMinutes`, `hourly` and `daily`. Events use Laravel overlap mutexes in addition to database ownership and filesystem locks. Run Laravel's scheduler and monitor command failures; merely enabling configuration does not create a running worker.

## Reproducing local integration verification

`tools/verify-local.py --context OWNED_CONTEXT --clamav-endpoint LOCAL_ENDPOINT --clamav-container OWNED_CONTAINER` runs full coverage with PostgreSQL 16, private-socket Redis and the explicitly owned ClamAV daemon, followed by MySQL 8.4 regression/concurrency checks and a serial benchmark. It creates disposable database containers with generated credentials, mounts no host directories, preserves logs under `artifacts`, and removes only its own fixtures. It does not start, update or remove the supplied ClamAV daemon. Native PHP must have the package/test extensions and Xdebug coverage available. These are local results, separate from GitHub Actions evidence.
