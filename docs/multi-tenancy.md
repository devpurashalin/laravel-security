# Multi-tenancy

Default TenantResolver returns null and supports single-tenant applications. Bind a resolver to the application's trusted tenant service. Do not return a tenant header, query parameter or URL segment until the host has authenticated and authorized that tenant. Global middleware precedes route middleware; initialize tenancy early enough or provide explicit early trusted mapping. Avoid resolving tenant-specific database connections before establishing identity.

Context identities include tenant in the HMAC. Incident aggregation and the dashboard include tenant. Tests verify tenant-scoped list/export and deny cross-tenant updates. A null tenant shows only null-tenant incidents; it is not a wildcard. A host RequestPolicyResolver can return tenant-specific limits/modes without mutating global configuration. Keep resolvers stateless under Octane.

Global IP restrictions and trusted CIDRs are infrastructure-wide. User/token restrictions take an optional trusted tenant scope. Automatic IP restrictions are off because IPs can represent NAT/mobile/corporate users across tenants. Persistent history, per-tenant notification configuration and a complete tenancy-framework compatibility matrix remain unimplemented. Custom listeners and stores can integrate those concerns. Never add a global dashboard bypass to expose other tenants' data.
