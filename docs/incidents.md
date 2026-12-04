# Incidents and privacy

Default storage writes bounded structured metadata to the Laravel logger. Database mode requires migration and sets `security.incidents.driver=database`. Queued persistence is optional; configure a real queue and a worker for `security` before enabling it. Default `sync` queues run inline. Ordinary clean requests do not query the incident database.

Database incidents aggregate by trusted tenant, pseudonymous identity, path HMAC, action/score, rule list and UTC hour. A unique digest and atomic occurrence increment avoid duplicate rows. The first payload is retained; later occurrences update count/time. Payload contains application, tenant (when configured), correlation, identity/IP HMAC, method, path HMAC, optional available route name, risk, action, rule metadata and timestamp. No query, raw body, raw path, raw user-agent, authorization header, credentials, arbitrary detector evidence or response content is persisted. HMAC values remain pseudonymous personal data, not anonymous data. Set a stable, strong dedicated privacy key if application key rotation must not break incident grouping.

Recursive sensitive-key redaction, depth/item/string bounds and control-character removal apply centrally. Redaction by key cannot reliably identify a secret embedded in arbitrary free-form prose. Built-in recording avoids that problem by not persisting free-form request data. Operators must keep resolution notes free of secrets. Protect log files, database, cache, queue payloads and backups with least privilege and encryption as appropriate.

Tables:

- security_incidents: unique aggregation ID, tenant index, score/action, JSON text payload, count, review status/resolution, first/last timestamps.
- security_audit_logs: dashboard review actor/action/details/timestamp.
- security_integrity_baselines: path digest, relative filename, SHA-256 hash, creation time.
- security_integrity_changes: path digest, change kind/hash/time.
- security_policy_versions: durable application-specific monotonic accepted policy version.

Schemas use portable Laravel migrations and indexed tenant, status and retention timestamps. There is no occurrence table; aggregation is intentional. There is no durable firewall/rule edit history or dependency-audit history yet. Dashboard reviews are audited. CLI firewall operations are not durably audited.

`security:prune --force` deletes expired incident rows using configured retention. It does not prune logs, integrity history, audit records or exported files; apply platform retention for those stores. Dashboard export is bounded to 10,000 rows and scoped to the current trusted tenant. CLI report/incidents intentionally give the trusted operator a global view. Automated archival, CSV export and occurrence-level retention are not implemented.

## Notifications

Email uses Laravel Notifications and queued SecurityAlert. Configure recipients and minimum score. WebhookAlert uses a custom queued channel, with generic, Slack `text`, legacy Teams webhook `text`, Discord `content`, or Telegram `chat_id`/`text` payloads. The endpoint must accept that format; newer Teams Workflow endpoints may need a custom adapter. Enable protected outgoing transport and allowlist the exact provider hostname. Telegram tokens embedded in URLs must remain in protected configuration, never logs.

Example target: `['provider'=>'generic','url'=>'https://alerts.example/hook','token'=>env('SECURITY_ALERT_TOKEN')]`. Webhooks send only application, score/correlation or a textual summary, never incident evidence. No external request is performed until notification queue work runs (unless the host uses a sync queue). Recipient/rule/tenant cooldown prevents repeated notifications. Jobs retry; failures are isolated from host requests. Real provider delivery and credentials have not been verified. There is no batching/digest worker yet. Subscribe to IncidentRecorded for provider-specific adapters, tenant-specific routing or SIEM export.
