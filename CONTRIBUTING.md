# Contributing

Use PHP 8.3+ and Composer. Run `composer install`, `composer test`, `composer analyse`, and `vendor/bin/pint --test`. Use the opt-in Redis and database integration settings described in docs/operations.md. Keep detector state immutable across requests and never execute inspected input.

Changes to security controls require a regression test that fails before the fix, legitimate-traffic fixtures, bounded work, and documented false-positive/failure behavior. Never lower assertions, add analysis suppressions, or exclude production code to obtain a passing build. Use named rules and version changes intentionally. Avoid storing raw input or transmitting customer data. Follow SECURITY.md for vulnerabilities.

Pull requests should explain the concrete trigger and resulting behavior, tests performed, compatibility, and operational risks. Update the requirements ledger and documentation when scope changes. Releases require all quality gates and explicit maintainer approval; see docs/releasing.md.
