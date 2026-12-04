<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\UserIdentityResolver;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use Illuminate\Auth\Middleware\AuthenticateWithBasicAuth;
use Illuminate\Contracts\Auth\Middleware\AuthenticatesRequests;
use Illuminate\Http\Request;

final class LaravelUserIdentityResolver implements UserIdentityResolver
{
    public function __construct(private Redactor $redactor) {}

    public function resolve(Request $request): ?string
    {
        $auth = app('auth');
        $known = (bool) config('security.identity.resolve_public_users', false);
        $guardName = null;
        if ($auth->hasResolvedGuards()) {
            $guard = $auth->guard();
            $known = $known || $guard->hasUser();
        }
        $route = $request->route();
        if ($route !== null) {
            foreach (app('router')->gatherRouteMiddleware($route) as $middleware) {
                [$class, $parameters] = array_pad(explode(':', $middleware, 2), 2, null);
                if (is_a($class, AuthenticatesRequests::class, true)) {
                    $known = true;
                }
                if (is_a($class, AuthenticateWithBasicAuth::class, true)) {
                    $known = true;
                    $guardName = $parameters === null ? null : (explode(',', $parameters)[0] ?: null);
                }
            }
        }
        if (! $known) {
            return null;
        }
        $user = $request->user($guardName);
        if ($user === null) {
            return null;
        }

        return $this->key((string) $user->getAuthIdentifier());
    }

    public function key(string $identifier): string
    {
        if ($identifier === '' || preg_match('/[\x00-\x1f\x7f]/', $identifier)) {
            throw new ControlUnavailable('identity');
        }

        return strlen($identifier) <= 256 ? $identifier : $this->redactor->fingerprint('user:'.$identifier);
    }
}
