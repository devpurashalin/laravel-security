# Upgrade guide

No released upgrade path exists yet. Before adopting a new pre-release, back up security tables/configuration, read CHANGELOG and compare the published configuration against package defaults. `vendor:publish` does not overwrite existing files by default. Review migration changes before running them. Maintain stable privacy keys if historical correlation is needed, and preserve remote policy high-water versions.

Test clean traffic and malicious regression fixtures in a disposable host, rebuild config/route caches, restart long-running workers and deploy initially in Monitor. Never update host dependencies automatically from a security audit result. Follow your change-control and rollback process.
