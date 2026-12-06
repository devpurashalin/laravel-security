# Response security

The existing default headers remain enabled. CSP, HSTS, sensitive-response cache policy, header auditing and buffered response inspection are opt-in under `security.response`. Host headers are preserved unless `overwrite` is explicitly enabled. `remove_headers` explicitly removes configured application-level headers; reverse proxies can add headers after PHP, so verify the deployed response too.

## CSP and trusted nonces

Start with `csp.report_only=true`, review browser reports and then choose enforcement. Configure directive values as lists. The exact expression `'nonce-{nonce}'` reuses a nonce created by the host application. The default resolver reads the private request attribute `_security_csp_nonce`; `nonce_source=vite` reads Laravel's existing `Vite::cspNonce()`. Neither source reads client headers or input. Bind `Contracts\CspNonceResolver` for another trusted server integration.

Create a fresh, cryptographically random nonce in the host on every request, before Shield or Blade uses it, and render that same nonce in script/style attributes. This package does not rewrite HTML or generate a second nonce. Long-running workers must refresh the host's Vite nonce per request. Missing or invalid required nonces restrict the affected directive to `'none'`; they never enable inline execution as a fallback. Invalid structured policy is reported with bounded operational metadata and a restrictive CSP fallback when CSP is enabled.

HSTS is added only to requests Laravel considers secure. Configure trusted proxies correctly. Preload requires a maximum age of at least one year and subdomain inclusion; operators must assess every subdomain before enabling it. No preload submission is performed.

## Sensitive responses and observations

Enable `sensitive_cache` with canonical path patterns or set the trusted server request attribute `_security_sensitive_response=true`. Its `no-store, private` policy preserves existing cache headers unless its explicit overwrite option is enabled.

Inspection reads only bounded, buffered text, JSON and XML responses with identity encoding. Streamed downloads, binary files, compressed bodies, excluded paths and oversized bodies are skipped without buffering or consuming their producers. JSON, HTML, status codes and response bytes are preserved. Findings identify disclosure or debug patterns; they are post-action observations and cannot prevent bytes that the host has already produced. This is not a complete data-loss-prevention system.

The native request-handled event also observes errors rendered before Shield middleware. Existing middleware observations are marked per request to avoid duplicate incidents. Rendered error observations record the actual response status and `enforced=false`, respecting disabled and exempt requests. Request state is removed after completion. No body, nonce, raw exception or disclosure evidence is persisted.

## Privacy boundaries

The shared redactor always removes sensitive fields and raw body fields even when optional configured field names are empty. It bounds recursive graphs, handles invalid UTF-8, and scrubs recognized credentials, private-key blocks, authorization/cookie lines and payment numbers in annotations before truncation. Custom field names extend the mandatory policy. Opaque unlabeled secrets cannot be reliably recognized; callers must avoid passing raw request/response bodies or arbitrary secret-bearing metadata to storage adapters. HMAC keys must be nonempty strings; invalid keys fail rather than collapsing to a shared string representation.

Tests exercise real Blade/Vite integration, Laravel-rendered exceptions, header ownership, nonce isolation, streamed/binary exclusions, response byte preservation, hostile configuration and recursive redaction. These checks do not qualify Livewire, Inertia or a production proxy deployment.
