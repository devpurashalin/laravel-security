# Deployment boundary and checklist

Laravel can only inspect requests reaching its front controller. Nginx/Apache/LiteSpeed, object storage, CDN caches and direct file responses require infrastructure rules. An application 403 is not evidence that a physical `.env` cannot be downloaded directly. No command rewrites infrastructure configuration.

Before enforcement:

1. Set the document root to the application's `public/`, never the repository root. Keep secrets, backups, source and database files outside it.
2. Verify `.env`, `.git/config`, `composer.json`, logs and backups are denied at ingress, including encoded/case/path variants. Test only an authorized deployment, with harmless sentinel files rather than real secrets.
3. Configure HTTPS, trusted proxy addresses/headers and trusted hosts. Never trust arbitrary X-Forwarded-For. Restrict ingress so external clients cannot impersonate a trusted proxy.
4. Set production environment, disable debug, provision keys, secure session cookies, review CORS and response headers.
5. Use a dedicated, authenticated shared Redis/cache namespace. Choose failure policy intentionally and test outages. Cache eviction can erase restrictions; configuration/edge controls must enforce durable restrictions.
6. Run migrations, provision queue workers and protect logs/database/backups. Configure retention and capacity alerts for all stores.
7. Monitor representative legitimate traffic. Review heuristic false positives, upload allowlists, API policies and path exceptions before Protect.
8. Define explicit dashboard Gate and tenant resolution before enabling UI. Keep telemetry disabled unless approved/configured.
9. Run audits, record/approve integrity baseline, schedule scans/advisory checks and confirm rollback/emergency procedure.
10. Complete the release acceptance gaps and independent review before production adoption.

## Nginx

Use `root /path/to/app/public;`, Laravel front-controller `try_files`, and deny hidden files except deliberately allowed `.well-known` resources. Restrict PHP execution to index.php and deny nonpublic files regardless of extension. Validate configuration with `nginx -t` and test the deployed result. Example snippets are recommendations requiring adaptation:

```nginx
location ~ /\.(?!well-known/) { deny all; }
location / { try_files $uri $uri/ /index.php?$query_string; }
```

Do not combine this blindly with existing location precedence or arbitrary PHP execution rules. Ensure physical private files are absent from the public root even if denies appear correct.

## Apache

Use a VirtualHost DocumentRoot at `public/`, disable directory listing, apply Laravel public/.htaccess only where overrides are intentionally allowed, and deny private paths at server level. Validate with `apachectl configtest`. Review encoded slash handling and alias directives. Avoid broad repository-root `.htaccess` workarounds; aliases/CDN origins can bypass them.

## LiteSpeed, shared hosting and cPanel

Set the domain's document root to `public/` where hosting permits. Put application files above public_html; only public assets and the front controller belong in public_html. Adjust bootstrap paths explicitly through the supported host deployment process. If the host forces repository-root serving, obtain provider-level denial rules and verify them before deployment. LiteSpeed's Apache compatibility does not guarantee identical rewrite/security behavior.

## AWS

Point ALB/CloudFront at a properly restricted origin, enable TLS, restrict origin security groups, and trust only the actual proxy chain. Keep S3 uploads private and signed where appropriate. Use Secrets Manager/parameter provisioning and least-privilege IAM. WAF/Shield, edge rate limits and network egress controls address traffic that PHP cannot safely handle. This package does not provision AWS resources.

## Docker and Kubernetes

Build immutable images with only public assets exposed by the web container. Run unprivileged, avoid mounting secrets into public/, and constrain egress. Set shared Redis/queue/database configuration across replicas. Use separate scheduled jobs for integrity/advisory scans; do not recursively scan per HTTP request. Baseline immutable image artifacts during a trusted release, and never silently approve unexpected changes. Do not share in-memory cache counters across replicas by assumption.
