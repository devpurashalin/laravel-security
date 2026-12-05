# Outgoing HTTP protection

Outgoing protection is optional and disabled by default. Enable `security.outgoing.enabled`, configure an exact destination `allow` list, then inject `DevpuraShalin\Security\Http\SafeHttpClient`. `get($url)` and `send($method, $url, $data, $headers)` retain their existing signatures. GET/HEAD data becomes a query string; other supported methods serialize bounded scalar/array data as JSON. Existing query parameters are retained. Responses are Laravel HTTP responses; HTTP 4xx/5xx throw a sanitized `OutgoingRequestFailed` carrying the status, without the remote body or previous exception.

Setting `security.outgoing.laravel_macro` additionally registers `Http::securityShield()`, returning this guarded client. A conflicting macro name fails explicitly. The package does not replace native Laravel HTTP methods or copy host global middleware/options into guarded transfers. Host HTTP fakes, request assertions and stray-request prevention remain usable.

## Default destination policy

`StrictDestinationPolicy` permits only allowlisted public HTTPS destinations on port 443. Deny entries override allow entries. Names are exact, case normalized, ASCII/punycode DNS names; a single final dot is normalized. Userinfo, fragments, control characters, backslashes, ambiguous numeric IP forms and IPv6 zones are rejected. Lists are limited to 256 names. Literal addresses are canonicalized and need no DNS lookup.

All returned DNS answers must pass the public-address policy; a mixed public/private answer fails rather than silently filtering. Private, loopback, link-local, multicast, documentation, reserved and selected transition/special-use ranges are excluded. DNS traversal is bounded to five names, 64 records and 16 addresses. The default resolver runs an isolated CLI PHP worker with `-n`, a 32 MiB memory limit, a 64 KiB output limit and a maximum two-second deadline, shortened to the request's remaining budget. CLI PHP and process creation are therefore needed for guarded hostname resolution. DNS failure is explicit; there is no unpinned retry.

Each hop receives a validated immutable destination and a fresh connection pinned with cURL's resolver override. The original hostname remains the TLS/SNI authority. Literal IP URLs use their fixed authority directly and cannot be pinned to another address. Environment proxies, cookies, automatic redirects and automatic content decompression are disabled for these transfers. The default transport requires PHP cURL backed by **libcurl 8.3.0 or newer**, which supplies the native aggregate response-header bound introduced for [CVE-2023-38039](https://curl.se/docs/CVE-2023-38039.html). Older libcurl fails explicitly; this optional feature requirement does not change the core PHP matrix.

TLS verification is mandatory, with TLS 1.2 as the minimum. An optional readable local CA bundle supports private trust roots without disabling certificate or hostname verification. Production policy still rejects private destinations. No private-address configuration bypass is provided.

## Resource and redirect limits

The default whole-operation external-I/O deadline is ten seconds, connection timeout three seconds and low-speed/read budget five seconds. Validation, DNS and every redirect share a monotonic deadline. Each destination is resolved and pinned again. Redirect following defaults to zero and is capped at five hops. Redirect loops, missing/ambiguous Location fields, invalid targets and exhausted budgets fail explicitly. A custom synchronous resolver/transport must honor its supplied deadline; PHP cannot preempt arbitrary extension code.

Cross-origin redirects discard every caller-supplied header and reject body-bearing methods. Same-origin 307/308 preserve exact serialized body bytes. Same-origin 303 converts to GET (HEAD stays HEAD); unsafe 301/302 method rewriting is rejected. Destinations must independently pass policy on every hop. Host authorization must not depend on unsigned redirect metadata.

The default response cap is 2 MiB, configurable up to 16 MiB. A bounded memory sink checks actual bytes before writing, including chunked responses without Content-Length. Declared oversized/malformed lengths are rejected. Compressed response bytes remain compressed; callers choosing to decompress must impose their own decompressed-size bound. Native headers are capped by libcurl separately from the body cap. Test fakes also undergo the body-size check.

Request structures have explicit node, depth, key and aggregate-byte bounds. Request body defaults to at most 1 MiB; URLs at most 16 KiB; headers at most 64 entries and 16 KiB combined. Unsafe transport/hop-by-hop headers are rejected. Request/response bodies, URL paths/queries and credentials are not placed in package failure messages or metrics. Sensitive arguments are marked for PHP exception traces. Host logging/event listeners remain the host's privacy responsibility.

## Extension contracts and observations

`OutgoingDestinationPolicy::resolve($url, $remainingSeconds)` returns `ResolvedDestination`; `OutgoingTransport::send(...)` receives the pinned destination, raw body and remaining limits. Both are trusted extension boundaries: custom implementations must retain SSRF, TLS, resource and privacy controls. `TimedDnsResolver` and `TimedProcessRunner` are additive extensions; original DNS/process contracts remain supported. The concrete default HTTP transport rejects an inconsistent URL/host/port/IP tuple.

Optional `security.outgoing.metrics.enabled` records six outcome classes and total latency in one application-keyed cache snapshot. Destination identities are keyed fingerprints; no raw hostname, tenant identity, path, query, credentials or body is stored. Only the current hour and at most 256 destinations are retained, with bounded integer counters. `HttpMetrics::snapshot()` exposes aggregates. A nonblocking lock avoids metrics contention delaying completed HTTP work; dropped observations/cache corruption/capacity exhaustion are visible operational faults rather than guaranteed complete accounting.

`OperationalReporter` emits bounded code/exception-class metadata, coalesces repeated codes for one minute, and falls back from Laravel logging to error_log then stderr. Its status records logging failures, coalesced faults and lost visibility in the current worker. It is not durable fleet-wide monitoring. Cache/metrics failure does not convert a completed remote operation into a retryable error.

## Verification scope

`OutgoingPolicyTest`, `BoundedDnsTest`, `OutgoingMetricsTest` and `OutgoingMacroTest` exercise policy, bounded parsing/process output, framework isolation and privacy/failure cases. `HttpTransportTest` uses actual owned loopback HTTP/TLS servers, ephemeral certificates and a **test-only** destination policy. Positive TLS and exact body tests run alongside untrusted CA/wrong-host rejection, oversized/chunked/header responses, stalls, compression and redirect credential tests. This fixture policy is not a production private-address exception.

The required CI HTTP matrix executes these real transport tests across PHP 8.3/8.4/8.5 and Laravel 12/13. Local and remote results are recorded separately in FINAL_PROGRESS.md and FINAL_DELIVERY_REPORT.md. Controlled fixtures do not certify public provider availability, high-throughput metrics, production networking or the complete host application's SSRF surface.
