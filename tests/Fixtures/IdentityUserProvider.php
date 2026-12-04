<?php

namespace DevpuraShalin\Security\Tests\Fixtures;

use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Support\Facades\Hash;

final class IdentityUserProvider implements UserProvider
{
    private string $password;

    public function __construct()
    {
        $this->password = Hash::make('fixture-password', ['rounds' => 4]);
    }

    public function retrieveById($identifier): ?Authenticatable
    {
        return (string) $identifier === '1' ? new GenericUser(['id' => 1, 'email' => 'one', 'password' => $this->password]) : null;
    }

    public function retrieveByToken($identifier, $token): ?Authenticatable
    {
        return null;
    }

    public function updateRememberToken(Authenticatable $user, $token): void {}

    public function retrieveByCredentials(array $credentials): ?Authenticatable
    {
        return ($credentials['email'] ?? null) === 'one' ? $this->retrieveById(1) : null;
    }

    public function validateCredentials(Authenticatable $user, array $credentials): bool
    {
        return Hash::check($credentials['password'] ?? '', $user->getAuthPassword());
    }

    public function rehashPasswordIfRequired(Authenticatable $user, array $credentials, bool $force = false): void {}
}
