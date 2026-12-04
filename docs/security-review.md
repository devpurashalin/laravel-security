# Package security self-review

This is a developer self-review, not an independent audit. Tests provide regression evidence for the implemented subset; the full acceptance gaps remain in requirements.md.

| Concern | Control/evidence | Remaining risk |
|---|---|---|
| Dashboard auth | Every controller action calls explicit Gate; routes use host auth/web; tests deny authenticated unauthorized users. | Host owns Gate/roles and trusted tenant resolution. |
| Cross-tenant access | Tenant-scoped list/export/update and identity derivation; tuple-encoded restriction keys. | Early resolver integration and CLI operator access require deployment review. |
| CSRF / XSS | Native web CSRF middleware, escaped Blade output, validated review fields, JSON content type. | Native middleware must remain enabled; operators must avoid secrets in notes. |
| SQL injection | Query builder parameters, constant aggregation SQL; no inspected input executes as SQL. | Detection is heuristic and does not fix host SQL vulnerabilities. |
| Secret/log leakage | No raw request/response payload/evidence; HMAC paths/IP; redaction/limits/control-character stripping; error classes only. | Custom providers and operator notes must preserve privacy. |
| Deserialization / RCE | No unserialize/eval/shell-input execution. Composer Process uses argument arrays. | Host/provider code remains trusted. |
| Regex / memory | Small fixed patterns, bounded subjects/depth/counts and bounded file metadata. | PHP/server input parsing occurs before middleware; edge limits required. |
| Race conditions | Redis single Lua INCR/EXPIRE, four-process test; incident unique key/increment; firewall mutation/index lock. | Cache/network partitions and persistence crash windows remain deployment risks. |
| Proxy trust | Uses Laravel/Symfony request IP; no ad-hoc forwarding headers. | Host must configure/restrict trusted proxies correctly. |
| Filesystem | Relative integrity roots constrained to base, no symlinks, no scan per request, no file modification/execution. | Local adversaries with write access can race scans; immutable deployments recommended. |
| Outgoing SSRF | Opt-in exact HTTPS allowlist, all DNS addresses checked, cURL pinning, no redirects/proxies, TLS verify. | Real network/handler validation and egress firewall still required. |
| Upload abuse | Actual finfo, size/count/extensions/signatures, bounded ZIP metadata and symlink/traversal rejection, optional scanner. | No claim of malware-free documents or safe application extraction. |
| Notification abuse | Queued minimal payloads, cooldown, retries and isolated failures. | Provider credentials/live delivery/batching not qualified. |
| Remote policy | Ed25519, size/schema/expiry checks, durable conditional monotonic version, no executable policy. | Pending only; database rollback/high-water backup procedure remains operational. |
| Supply chain | Composer audit, platform constraints, CI matrix and review-only archive workflow. | The repaired GitHub CI passed all 28 jobs; independent security review remains outstanding. |

## Defects found and fixed during implementation

1. Upload iteration passed a temporary array by reference: real detector-registry tests exposed it; now traverses a variable.
2. Plus-encoded query spaces escaped SQL indicator matching: query decoding fixed with a regression fixture.
3. MIME fakes exposed reliance on polymorphic metadata: validation now reads actual file bytes using finfo.
4. Host exceptions could be caught by a fail-open handler and risk double execution: host invocation is outside inspection exception handling; regression tests cover once-only execution.
5. Fresh Laravel kernel already resolved before provider boot: use ServiceProvider callAfterResolving to cover both states; fresh-host smoke regression now verifies actual HTTP behavior.
6. Delimiter-based tenant restriction keys could collide: JSON tuple encoding isolates identities; explicit collision fixture added.
7. Equivalent IPv6 spellings could miss a restriction: canonicalized key identity with regression coverage.
8. Firewall index and entry writes could race: both management mutations occur under the same shared lock.
9. Separate Redis add/increment could leave a counter without expiry in a delayed-operation race: a single Lua operation increments and sets TTL.
10. Rotating unverified bearer strings could evade identity-only throttles: independent IP counters now constrain them; regression test added.
11. Incident aggregation could conflate monitor/block actions: action and score now participate in aggregation identity.
12. Compressed external responses could expand before the size check: automatic decompression is disabled; consumers own bounded decompression.

No known critical exploit remains in the reviewed implemented paths, but this statement is not a completeness guarantee. The listed operational limits and missing capabilities prohibit a production-ready verdict.
