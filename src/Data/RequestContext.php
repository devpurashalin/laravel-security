<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Data;

use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Services\Redactor;
use Illuminate\Http\Request;

final readonly class RequestContext
{
    public function __construct(public Request $request, public string $path, public string $sample, public string $ip, public ?string $tenant, public string $identity, public string $correlation, public bool $ambiguous, public string $body = '', public bool $afterAuthentication = true, public ?string $userId = null) {}

    public static function from(Request $request, TenantResolver $tenants, Redactor $redactor, bool $afterAuthentication = true): self
    {
        return self::build($request, $tenants, $redactor, $afterAuthentication, null, true);
    }

    public static function resolved(Request $request, TenantResolver $tenants, Redactor $redactor, ?string $userId): self
    {
        return self::build($request, $tenants, $redactor, true, $userId, false);
    }

    private static function build(Request $request, TenantResolver $tenants, Redactor $redactor, bool $afterAuthentication, ?string $userId, bool $lookupUser): self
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
        $user = $afterAuthentication && $lookupUser ? $request->user() : null;
        $userId = $user !== null ? (string) $user->getAuthIdentifier() : $userId;
        $credential = $request->bearerToken();
        $session = $afterAuthentication && $request->hasSession() && $request->session()->isStarted() ? $redactor->fingerprint($request->session()->getId()) : null;
        $identity = $userId !== null ? 'user:'.$userId : ($credential !== null && $credential !== '' ? 'token:'.$redactor->fingerprint($credential) : ($session !== null ? 'session:'.$session : 'ip:'.$ip));

        return new self($request, $path, substr($sample, 0, $limit), $ip, $tenant, $redactor->fingerprint(json_encode([$tenant, $identity], JSON_THROW_ON_ERROR)), self::correlation($request), $ambiguous, (string) $body, $afterAuthentication, $userId);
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

        return new self($request, $path, '', $ip, null, $redactor->fingerprint(json_encode(['unavailable_context', $ip], JSON_THROW_ON_ERROR)), self::correlation($request), $ambiguous, '', false);
    }

    private static function correlation(Request $request): string
    {
        $value = $request->attributes->get('_shield_correlation');
        if (! is_string($value) || ! preg_match('/^[a-f0-9]{32}$/D', $value)) {
            $value = bin2hex(random_bytes(16));
            $request->attributes->set('_shield_correlation', $value);
        }

        return $value;
    }

    /** Shared metadata-only path normalization; never reads a body or identity. */
    public static function canonicalPathFor(Request $request): string
    {
        return self::canonicalPath($request)[0];
    }

    private static function canonicalPath(Request $request): array
    {
        // Match Laravel's router-relative path, including installations under a base URL.
        $raw = $request->getPathInfo();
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
        $path = rtrim('/'.ltrim(preg_replace('~/+~', '/', $path), '/'), '/') ?: '/';

        return [$path, $ambiguous];
    }
}
