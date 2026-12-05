# API request policies

Every eligible HTTP request is inspected independently of client identity. No rule treats a browser, mobile client, cURL or Postman as malicious merely because of its user agent. Laravel authentication and application authorization remain authoritative.

Configure path policies in `security.policies`. The default policy resolver uses router-relative canonical paths (including subdirectory installations), treats trailing-slash-equivalent URLs/patterns consistently with Laravel routing, and the existing policy boundary preserves mandatory published global requirements when a trusted tenant resolver adds restrictions. Supported controls include `methods`, `content_types`, `max_bytes`, `pagination_max`, `required_json`, `api_versions`, `json_schema` and `graphql`. `api_versions` checks the configured `security.api.version_header` (default `X-API-Version`), and lists intersect across the global/tenant boundary. Size limits inspect actual bounded bytes as well as declared length, and rewind the stream for the application. An invalid required policy fails closed in Protect/Strict.

```php
'policies' => [
    '/api/orders' => [
        'methods' => ['POST'],
        'content_types' => ['application/json'],
        'max_bytes' => 16384,
        'api_versions' => ['v2'],
        'json_schema' => [
            'type' => 'object',
            'properties' => ['quantity' => ['type' => 'integer', 'minimum' => 1, 'maximum' => 100]],
            'required' => ['quantity'],
            'additionalProperties' => false,
        ],
    ],
    '/graphql' => ['graphql' => ['max_depth' => 12, 'max_tokens' => 2000, 'max_complexity' => 500]],
],
```

JSON bodies are fully decoded within `api.json_max_bytes` (default 32,768 bytes) and `api.json_max_nodes` (default 2,000 values/containers), with the existing depth limit. Oversized or excessively wide JSON produces an explicit resource-policy finding; the package does not claim to scan an uninspected suffix. These resource policies reject in Protect/Strict and observe in Monitor. Increasing JSON budgets is an explicit capacity decision; the global body ceiling remains mandatory. The general lexical sample still has its separate inspection limit. Multipart uploads use their file inspection pipeline. Vendor `+json` media types are structurally recognized but must also be permitted by configured content-type policy.

JSON Schema uses Opis 2.6.3 or newer in compliant mode. Schemas are trusted application configuration, never request-provided. No filesystem/network resolver or executable extension is registered. Supported references are nonrecursive local JSON pointers (`#/$defs/...`); external references, identifiers and dynamic/recursive references are rejected as configuration failures. Schema text is limited to 32 KiB and expansion to 256 nodes. Regex patterns are limited to 16 unique patterns and 256 bytes each; PCRE backtracking/recursion limits are temporarily bounded and restored in `finally`. Every request string/key is preflighted against configured patterns so a regex resource failure cannot be hidden in a negated/conditional branch. A resource failure is a visible unavailable-control response in enforcement modes, rather than an ignored validation failure. Use simple anchored patterns and application validation for detailed domain constraints. This is a deliberately bounded local schema profile, not support for every possible recursive schema.

GraphQL uses webonyx/graphql-php 15.52.1 or newer with parser token and recursion limits. It accepts JSON envelopes, raw `application/graphql` bodies and GET `query`/JSON `variables` parameters. Batched envelopes and unresolved persisted queries are rejected when GraphQL policy is enabled: a trusted host integration must expand persisted queries before inspection. Fragment expansion has an explicit work budget and rejects recursive/missing fragments. Depth and conservative expanded selection count are enforced before any application resolver runs; directives are conservatively counted even when they might skip a selection.

Bind `Contracts\GraphqlSchemaProvider` to supply the actual trusted `GraphQL\Type\Schema`. The package then applies native document validation, depth and complexity rules, including host field complexity functions and variables, with one reported validation/coercion error. Complexity functions must be bounded, pure and free of database/network calls; application field resolvers are never executed by inspection. Without a provider, limits cover syntax and expanded selections; resolver-specific list cost and full schema semantics remain the host's responsibility. Package inspection does not replace server validation or authorization.

Global and tenant schemas/GraphQL constraints are evaluated together: a tenant cannot replace a mandatory schema with `true` or remove the global depth budget. Native authentication phase integration is documented in authentication-enforcement.md. See idempotency.md for durable duplicate protection and webhooks.md for optional signature/replay profiles. Authentication event correlation, token revocation/OTP completion and Sanctum/Passport qualification remain outstanding.

Maintainer references: [Opis compliant validator](https://opis.io/json-schema/2.x/php-validator.html), [GraphQL resource controls](https://webonyx.github.io/graphql-php/security/).
