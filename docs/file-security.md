# File inspection and private quarantine

See the [internal file-security review](file-security-review.md) for tested threat boundaries and remaining qualification limits.

Upload inspection runs before host request handling. It bounds file count, tree traversal, actual streamed bytes, total bytes, elapsed time and shared processing permits. It checks canonical names, extension/MIME/signature agreement and executable indicators. Structural image/PDF inspection follows detected content as well as recognized extensions, so an allowed filename alias cannot bypass it. Recognized unsupported archives, compound Office formats and RTF are rejected. JPEG, PNG, GIF and WebP decoding runs in a separate PHP process with a 64 MiB memory limit and a bounded deadline. Install GD for image decoding and ZIP for ZIP inspection. Missing required inspection capability fails closed in Protect mode.

ZIP inspection never extracts entries. It checks actual decompressed bytes, CRC, entry count, compression ratio, paths, duplicate names, Unix file types, encryption, nested archives and executable/active content. Unsupported archive formats are rejected. PDF inspection now requires successful bounded native syntax/stream checks and complete object JSON inspection, in addition to byte indicators. It rejects active actions, forms, annotations, attachments, encryption, unresolved references, ambiguous names and opaque filters. This is a conservative static policy, not a renderer, content disarm service or guarantee that a downstream PDF reader is exploit-free.

## Optional antivirus

Enable `security.uploads.clamav.enabled` and set `endpoint` to a local Unix socket or numeric loopback TCP endpoint. Remote destinations are refused. The INSTREAM adapter bounds input, reply size and the entire operation deadline. Keep ClamAV definitions current operationally; the adapter does not download definitions or launch a daemon. A clean verdict means only that this engine accepted these bytes under its current definitions and limits.

Alternatively bind `Contracts\FileScanner`. Its `scan` method receives a stream, a byte limit and remaining seconds and returns `Data\FileScanResult`. The existing `Contracts\UploadScanner` adapter remains supported. Scanner diagnostic text and malware names are not persisted. A configured provider returning `unscanned` cannot approve a file.

Enabling either provider invalidates an earlier unscanned approval. Increment `security.quarantine.policy_version` whenever custom scanner code or its policy changes so older clean receipts require reinspection too.

`scanner_required=true` requires a clean scanner verdict. `scanner_failure=manual_review` (default) or `reject` both prevent approval when scanning is unavailable. Protect returns a control-unavailable response rather than labeling infrastructure failure as malware or automatically restricting an innocent IP. Monitor remains report-only and does not make host upload storage safe automatically.

## Required native PDF tool approval

PDF inspection requires a Linux CLI runtime with POSIX/pcntl and an explicitly approved qpdf executable. Unsupported platforms or unavailable limits fail closed. macOS refused the address-space cap during verification, so there is no unbounded macOS fallback. Removing PDF from the configured allowlist is appropriate when the host cannot provision its required inspection capability.

A version string alone is insufficient. As of 5 December 2026, the project documents two security backports beyond the latest 12.4.2 release: [linearization hint allocation limits](https://github.com/qpdf/qpdf/commit/1894bd5a3e12aafe1624d92b5eff9ad1ca6024ee) and [PNG predictor overflow rejection](https://github.com/qpdf/qpdf/commit/42e2c965d7d66220ae9d81c79acff5475f57baf3). See the [maintainer release notes](https://qpdf.readthedocs.io/en/latest/release-notes.html). The package does not silently accept an arbitrary system qpdf or infer these patches from a reported version.

`tools/build-qpdf.py` builds pinned release source `4eba95899886e851cc41d76886483b347612f2a8` with only those two maintainer C++ fixes, links the parser core statically, preserves upstream license notices and executes all three upstream security regression fixtures under resource limits. It requires Linux, git, cmake, a C++20 compiler, zlib and JPEG development headers. Supply new absolute `--prefix` and `--work` paths; existing paths are refused. It installs only into the explicit prefix and never replaces system qpdf. `build.json` records source/patch hashes, regression guards, dynamic OS dependencies, actual version and executable SHA-256. Keep OS libraries patched separately; Composer audit does not assess these native dependencies.

Deploy the approved executable consistently to all application nodes with read/execute permission for the CLI worker and write permission restricted to the deployment owner. Set `SECURITY_PDF_BINARY` to its absolute path and `SECURITY_PDF_BINARY_SHA256` to the actual lowercase 64-character digest from the reviewed build manifest. Defaults have no approved digest and therefore cannot approve PDFs. The adapter verifies the pin and qpdf >=12.4.2; the fixed worker rechecks the digest before replacing itself with qpdf under enforced limits. A trusted checksum is an operator approval of the reviewed build, not an automatic proof that arbitrary code is safe.

Native limits: 256 MiB address space, two CPU seconds per invocation, no core dumps or regular-file output, and 32 descriptors. The adapter shares at most five wall-clock seconds across version, syntax/stream check and JSON operations, within the enclosing upload deadline. JSON output is capped at 1 MiB. Defaults allow 1,000 objects, 100 pages, 512 KiB total decoded streams and the configured image-pixel ceiling. Unknown remaining stream filters are refused; a remaining JPEG filter is accepted only for an image with bounded declared dimensions. Generalized streams must be fully represented and decoded within budget. These checks do not certify every codec or PDF rendering behavior.

Native resource/output/transport failures remain distinct from recognized malformed syntax and never become a malware verdict. Changing the executable pin changes the quarantine policy fingerprint. The built-in policy protocol also advanced to version 2: existing approvals require reinspection even if an older published configuration lacks new PDF settings. For an existing published configuration, merge the new `uploads.pdf` settings from the package defaults while retaining the host policy. Rebuild config cache, restart long-lived workers and rescan retained objects before release after policy/tool upgrades. Keep one reviewed artifact, configuration, path and pin across nodes; independently rebuilt binaries may have different digests.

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

`tools/verify-pdf-runtime.py --context OWNED_CONTEXT --image PATCHED_IMAGE --package-tests --composer COMPOSER_PHAR` exercises the patched native worker, inherited kernel limits and generated PDF cases in a network-disabled Linux container. It also copies selected package/test/vendor code, checks actual Composer platform requirements and runs the real Laravel PDF/quarantine tests. It copies no host environment credentials or application `.env` files, mounts no host directories, preserves results and removes its own container. Source Docker recipe: `tests/Fixtures/pdf-runtime.Dockerfile`; the build context must contain the recipe and `tools/build-qpdf.py` under the name `build-qpdf.py`.
