<?php

namespace DevpuraShalin\Security\Tests;

use DevpuraShalin\Security\SecurityServiceProvider;

abstract class TestCase extends \Orchestra\Testbench\TestCase
{
    protected function getPackageProviders($app): array
    {
        return [SecurityServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('security.privacy.key', 'test-key');
        $app['config']->set('security.cache_store', 'array');
        $app['config']->set('database.default', 'testing');
        if ($driver = getenv('SHIELD_DB_DRIVER')) {
            $app['config']->set('database.default', 'external');
            $app['config']->set('database.connections.external', ['driver' => $driver, 'host' => getenv('SHIELD_DB_HOST') ?: '127.0.0.1', 'port' => getenv('SHIELD_DB_PORT') ?: ($driver === 'pgsql' ? 5432 : 3306), 'unix_socket' => getenv('SHIELD_DB_SOCKET') ?: '', 'database' => getenv('SHIELD_DB_DATABASE') ?: 'shield_test', 'username' => getenv('SHIELD_DB_USERNAME') ?: 'root', 'password' => getenv('SHIELD_DB_PASSWORD') ?: '', 'prefix' => '', 'charset' => 'utf8', 'sslmode' => 'prefer']);
        }

        $app['config']->set('database.connections.testing', ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
    }

    protected function defineDatabaseMigrations(): void
    {
        $this->loadMigrationsFrom(__DIR__.'/../database/migrations');
    }
}
