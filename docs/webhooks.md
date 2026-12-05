# Signed webhooks and durable replay protection

Incoming webhook profiles are optional and perform no outgoing network requests. Configure named server-owned credentials and select the profile on a mutation endpoint:

```php
'webhooks' => ['providers' => [
    'billing' => [
        'driver' => 'stripe',
        'secrets' => [env('BILLING_WEBHOOK_SECRET')],
        'tolerance' => 300,
        'retention' => 604800,
    ],
]],
'policies' => ['/hooks/billing' => ['webhook' => 'billing']],
```

Supported default adapters are `github`, `slack` and `stripe`. Provider secrets are configuration only, never copied into request traces, incidents or queues. Profiles require 1–4 nonempty secrets of 16–4,096 bytes. Use high-entropy credentials and a protected configuration cache. Retain old/new keys together during an authorized rotation. No real provider credentials or live provider deliveries have been used to qualify this implementation.

The automatic authenticated route phase verifies the original bounded body bytes, rewinds the stream, and claims an authenticated receipt before the host controller executes. It does not re-encode JSON or normalize form contents before verification. POST is required. Existing native authentication, authorization and CSRF behaviour is preserved. Register an appropriate API webhook route and any host-approved CSRF exception explicitly; the package does not remove host CSRF protection.

- GitHub verifies `X-Hub-Signature-256` using HMAC-SHA256 over the original body. SHA-1 signatures are not accepted. The official public test vector is included in regression tests.
- Slack verifies the versioned HMAC over its timestamp and original body and enforces a signed timestamp window. JSON event identifiers are used only after signature verification; form/command requests use the authenticated body fingerprint.
- Stripe verifies its timestamp/body HMAC and version-1 signatures, supports bounded rotation signatures and rejects duplicate timestamps. Event identifiers are taken from authenticated JSON. Re-signed deliveries of the same event/body use the same durable receipt.

Comparisons use constant-time equality. Signatures are bounded, and multiple visible instances of signature/timestamp headers are rejected. Infrastructure may merge or discard duplicate headers before PHP, so proxy/web-server header policy remains necessary. `WebhookClock` supplies Unix seconds independently from rate-limit clocks; keep application hosts synchronized with a trusted time source. Tolerance must be 1–900 seconds. Replay retention must exceed twice the timestamp tolerance plus 60 seconds and cannot exceed seven days.

Receipt scope includes application and the configured logical provider/destination profile. It excludes caller IP, bearer credentials, request-selected tenant, URL variations and unsigned delivery headers: changing them cannot create a new authenticated delivery. Routes sharing one profile share its receipts, including aliases. Configure distinct profile names and preferably distinct credentials for independently processed destinations, and validate the signed account/tenant mapping in the host. Stripe/Slack event identifiers are keyed fingerprints; other messages use a keyed fingerprint of the signed body. No raw event identifier, payload, credential or signature is stored in the receipt. Changing the signed body under an existing authenticated event ID returns 422.

**Provider protocol boundaries matter.** GitHub body signatures do not authenticate arbitrary delivery/event headers and contain no signed timestamp. Do not use unsigned headers as sole authority for a privileged business action. Validate expected event schemas and configure fixed routes/actions in the host. Its replay guarantee is bounded by retained receipts; a captured old body cannot be cryptographically dated after those receipts expire. Timestamped providers reject old captured signatures, but a provider can legitimately re-sign a historical event; application-owned business event IDs and appropriate retention are still required. Identical authenticated bodies without a signed event identifier are conservatively grouped during retention.

Only a successful host 2xx response completes an accepted webhook receipt. A repeated completed delivery receives an empty 204 without repeating host work; this acknowledges recorded prior acceptance, not a new execution or proof of downstream business completion. A pending/uncertain duplicate returns 409. Host exceptions propagate and retain the pending receipt; non-2xx host outcomes become uncertain while preserving their actual recorded HTTP status and real response. `UncertainIdempotencyStore` is an additive outcome extension; a custom base store without it retains non-2xx work pending rather than inventing a status. An unavailable ledger or required verifier fails closed with 503 in Protect/Strict. Completion outages retain pending ownership. Use the explicit audited reconciliation described in idempotency.md; never clear an active claim merely to admit retries.

Monitor verifies/observes invalid signatures but neither rejects nor reserves work. Do not rely on the package as webhook authentication while Monitor or emergency mode is active; retain the host/provider's existing verification until intentional enforcement activation. There is no implicit authentication replacement. Valid signature verification does not disable mandatory IP/rate/request controls or host authorization. Review false positives in representative staging and size the JSON/body budgets for legitimate provider deliveries.

Webhook and ordinary `idempotency` policies cannot be nested on one endpoint: separate receipt completion ordering could falsely acknowledge lost work. Select the webhook profile, which already uses the durable IdempotencyStore. Apply the idempotency migration and configure its autonomous named ledger connection when host transaction wrappers or tenant connection changes require one. Storage is bounded by the same capacity and completed-receipt pruning rules; pending/uncertain work is not automatically expired. Database throughput, live provider retries and deployment-specific tenant routing require further qualification.

`Contracts\WebhookVerifier` allows a trusted custom protocol adapter returning only `VerifiedWebhook` keyed fingerprints. `Contracts\WebhookClock` allows a controlled Unix time source. Custom adapters must bound input/work, authenticate any identifier used for replay scope and avoid logging secret metadata. They do not execute host business logic.

The older `Http\WebhookVerifier::verify(provider, body, timestamp, signature, secret, tolerance)` bool API remains available for its timestamp-plus-body HMAC protocol. Its original regression assertions are preserved. Successful verification consumes a durable, capacity-bounded nonce instead of an evictable cache key, and still rejects that nonce after cache eviction. It is a verification-consumption API, not a processing receipt or provider-specific adapter. It now requires the idempotency migration; unavailable storage cannot report successful verification. Tolerances/body/key lengths are bounded. Prefer named profiles for provider-specific processing/acknowledgement semantics.

Maintainer protocol references: [GitHub validation](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries), [Slack request verification](https://docs.slack.dev/authentication/verifying-requests-from-slack/), [Stripe signature implementation](https://github.com/stripe/stripe-php/blob/master/lib/WebhookSignature.php).
