# Design references

Reviewed against official sources on 4 December 2026:

- [Laravel 13 release/support requirements](https://laravel.com/php/docs/13.x/releases): PHP/framework support policy.
- [Laravel package development](https://laravel.com/php/docs/13.x/packages): discovery, provider, resources and publishing.
- [Laravel middleware](https://laravel.com/php/docs/12.x/middleware): request/response lifecycle.
- [Symfony HttpFoundation](https://symfony.com/doc/current/components/http_foundation.html) and [trusted proxies](https://symfony.com/doc/current/deployment/proxies.html): HTTP context and proxy trust boundary.
- [PHP hash_equals](https://www.php.net/manual/en/function.hash-equals.php): constant-time HMAC comparison.
- [Composer CLI audit](https://getcomposer.org/doc/03-cli.md#audit): supported advisory mechanism.
- [OWASP SSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html): destination validation, DNS and redirect risks.

Established libraries used rather than reimplementing their primitives: Laravel/Symfony HTTP and proxy handling, Symfony IpUtils CIDRs, Laravel cache atomic operations/locks, fileinfo MIME identification, PHP cryptographic primitives, Composer audit and Symfony Process. Heuristic attack patterns are deliberately small and bounded; this package does not bundle a complete OWASP CRS/libinjection parser and does not claim equivalent detection coverage.
