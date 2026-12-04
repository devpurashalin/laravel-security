<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Data;

use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Services\Redactor;
use Illuminate\Http\Request;

final readonly class RequestContext
{
    public function __construct(public Request $request, public string $path, public string $sample, public string $ip, public ?string $tenant, public string $identity, public string $correlation, public bool $ambiguous, public string $body = '') {}

    public static function from(Request $request, TenantResolver $tenants, Redactor $redactor): self
    {
        [$path, $ambiguous] = self::canonicalPath($request);
        $limit = (int) config('security.limits.inspect_bytes');
        $stream = $request->getContent(true);
        $body = is_resource($stream) ? stream_get_contents($stream, $limit) : '';
        if (is_resource($stream)) {
            rewind($stream);
        }
        $sample = substr((string) $request->server('QUERY_STRING', ''), 0, $limit).' '.substr((string) $body, 0, $limit);
        $ip = (string) $request->ip(); // Symfony/Laravel's configured trusted proxy handling only.
        $tenant = $tenants->resolve($request);
        if ($tenant !== null && (strlen($tenant) > 255 || preg_match('/[\x00-\x1f\x7f]/', $tenant))) {
            throw new \InvalidArgumentException('Invalid trusted tenant identifier.');
        }
        if (! filter_var($ip, FILTER_VALIDATE_IP)) {
            throw new ControlUnavailable('identity');
        }
        $ip = inet_ntop(inet_pton($ip));
        $user = $request->user();
        $credential = $request->bearerToken();
        $identity = $user ? 'user:'.$user->getAuthIdentifier() : ($credential ? 'token:'.$redactor->fingerprint($credential) : 'ip:'.$ip);

        return new self($request, $path, substr($sample, 0, $limit), $ip, $tenant, $redactor->fingerprint(json_encode([$tenant, $identity], JSON_THROW_ON_ERROR)), bin2hex(random_bytes(16)), $ambiguous, (string) $body);
    }

    /** A metadata-only context for mandatory local checks when trusted identity resolution fails. */
    public static function fallback(Request $request, Redactor $redactor): self
    {
        [$path, $ambiguous] = self::canonicalPath($request);
        try {
            $ip = (string) $request->ip();
        } catch (\Throwable) {
            $ip = 'unavailable';
        }
        $ip = filter_var($ip, FILTER_VALIDATE_IP) ? inet_ntop(inet_pton($ip)) : 'unavailable';

        return new self($request, $path, '', $ip, null, $redactor->fingerprint(json_encode(['unavailable_context', $ip], JSON_THROW_ON_ERROR)), bin2hex(random_bytes(16)), $ambiguous);
    }

    private static function canonicalPath(Request $request): array
    {
        $raw = explode('?', $request->getRequestUri(), 2)[0];
        $ambiguous = strlen($raw) > config('security.limits.path_bytes');
        $path = substr($raw, 0, config('security.limits.path_bytes'));
        for ($i = 0; $i < 3; $i++) {
            $decoded = rawurldecode($path);
            if ($decoded === $path) {
                break;
            } $path = $decoded;
        }
        $ambiguous = $ambiguous || preg_match('//u', $path) !== 1 || str_contains($path, '%') || (bool) preg_match('/[\x00-\x1f\x7f]/', $path);
        $path = str_replace('\\', '/', $path);
        $path = '/'.ltrim(preg_replace('~/+~', '/', $path), '/');

        return [$path, $ambiguous];
    }
}
