# Optional dashboard

Enable `security.dashboard.enabled` only after authentication and the configured `viewSecurityShield` Gate are established. Routes also use `web` and `auth` middleware by default. Being authenticated alone does not grant access. Never remove both the host authorization and route middleware.

```php
Gate::define('viewSecurityShield', fn ($user) => $user->hasSecurityAdministratorRole());
```

The example role method belongs to the host application; implement an explicit application policy. The package does not create users, roles or permissions. The default prefix is `/security-shield`.

Implemented: responsive Blade incident list, minimum-score/status filters, pagination, escaped details, reviewed/resolved status with validated resolution, CSRF-protected POST, audit trail, tenant scope, bounded streamed JSON export. The database incident store must be configured for useful data. The dashboard has no external assets or frontend build dependencies.

It does not implement the complete requested overview charts, firewall management, rules management, live health panel, category/date search or CSV export. Those are acceptance gaps, not hidden controls. Use CLI/configuration for implemented operational management. In multi-tenant applications the Gate must authorize the trusted active tenant and TenantResolver must return it on every dashboard route. CLI administrators operate outside that per-tenant dashboard boundary.
