# HTTP and API security

The global middleware covers requests reaching Laravel regardless of browser/client, path existence, web/API route groups, Inertia, Livewire or authentication library. It does not classify cURL/Postman/Python as malicious. It runs before route middleware; authenticated users, route names and tenant context might not yet be available. Configure server-side context resolution early or use ApplicationReporter after authentication for identity-dependent findings.

Example path policies in published configuration:

```php
'policies' => [
    '/api/v1/*' => ['rate'=>60, 'window'=>60, 'pagination_max'=>100],
    '/api/v1/orders' => [
        'mode'=>'protect', 'methods'=>['POST'],
        'content_types'=>['application/json'], 'required_json'=>['items'],
    ],
],
```

Required JSON keys are top-level presence checks on bounded JSON, not JSON Schema or GraphQL complexity validation. Pagination checks cover `per_page`. Business validation remains the host's responsibility. Endpoint rate groups share a bucket when their effective policy settings are identical. The global limit counts all paths together per resolved identity, preventing path randomization from bypassing that limit. Fixed windows can allow a burst across boundaries; they are not sliding windows or concurrency semaphores.

Global identity selects an available authenticated user, otherwise a non-secret bearer-token fingerprint, otherwise IP. An independent IP bucket (default 300/window) also constrains rotating unverified bearer strings. Use ingress limits and authentication integration for stronger anonymous-abuse controls. NAT users share an IP bucket. Existing host Laravel throttles remain independent.

401/403/404/419 response counters detect repeated failures after the response. They cannot reverse a completed business action and do not identify invalid/revoked tokens independently. Integrate OTP failures, token revocation, password reset abuse, BOLA/BFLA, resource budgets and idempotency through custom detectors and ApplicationReporter. Sanctum and Passport are not required and their dedicated compatibility suites have not been run. REST/JSON requests work directly; GraphQL-specific cost analysis is not implemented.

## Webhook verification

```php
$valid = app(\DevpuraShalin\Security\Http\WebhookVerifier::class)
    ->verify('provider-a', $request->getContent(), $timestamp, $hexSignature, $secret);
abort_unless($valid, 401);
```

Protocol is hex HMAC-SHA256 of `timestamp.raw-body`, where the period is literal. Timestamp tolerance defaults to 300 seconds. The verified signature is atomically reserved for twice that tolerance, rejecting replay. Cache failure throws; fail closed in the webhook endpoint. Providers using another signing format need an adapter; never apply this verifier to a mismatched provider protocol. Supply tenant-qualified provider names when secrets are tenant-specific. Idempotency for successful business actions remains a separate application responsibility.

## Outgoing HTTP

Use `SafeHttpClient::get($url)` or `send($method,$url,$json,$headers)` explicitly. Ordinary Laravel Http calls are not changed. Only exact allowlisted HTTPS hostnames on port 443 pass. DNS results must all be public; one validated address is pinned with cURL. Redirects are never followed, proxies disabled, TLS verification required, automatic decompression disabled, and response size/timeout bounded. The response may remain compressed; consumers must not decompress untrusted data without their own expansion limit. Network egress controls are still necessary. Tests use fake transport and injected DNS; real TLS, DNS rebinding under live network conditions, and alternate HTTP transports require deployment testing.
