<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Data;

use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Services\Redactor;
use Illuminate\Http\Request;

final readonly class RequestContext
{
    public function __construct(public Request $request, public string $path, public string $sample, public string $ip, public ?string $tenant, public string $identity, public string $correlation, public bool $ambiguous, public string $body = '') {}

    public static function from(Request $request, TenantResolver $tenants, Redactor $redactor): self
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
        $ambiguous = $ambiguous || str_contains($path, '%') || (bool) preg_match('/[\x00-\x1f\x7f]/', $path);
        $path = str_replace('\\', '/', $path);
        $path = '/'.ltrim(preg_replace('~/+~', '/', $path), '/');
        $limit = (int) config('security.limits.inspect_bytes');
        $stream = $request->getContent(true);
        $body = is_resource($stream) ? stream_get_contents($stream, $limit) : '';
        if (is_resource($stream)) {
            rewind($stream);
        }
        $sample = substr((string) $request->server('QUERY_STRING', ''), 0, $limit).' '.substr((string) $body, 0, $limit);
        $ip = (string) $request->ip(); // Symfony/Laravel's configured trusted proxy handling only.
        $tenant = $tenants->resolve($request);
        $user = $request->user();
        $credential = $request->bearerToken();
        $identity = $user ? 'user:'.$user->getAuthIdentifier() : ($credential ? 'token:'.$redactor->fingerprint($credential) : 'ip:'.$ip);

        return new self($request, $path, substr($sample, 0, $limit), $ip, $tenant, $redactor->fingerprint(($tenant ?? '').'|'.$identity), bin2hex(random_bytes(16)), $ambiguous, (string) $body);
    }
}
