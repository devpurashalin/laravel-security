<?php

namespace DevpuraShalin\Security\Tests\Feature;

use DevpuraShalin\Security\Contracts\ProcessRunner;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Services\ApplicationReporter;
use DevpuraShalin\Security\Services\AuthenticationListener;
use DevpuraShalin\Security\Services\DependencyAuditor;
use DevpuraShalin\Security\Services\SymfonyProcessRunner;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Auth\Events\Failed;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Assert;

final class MonitoringTest extends TestCase
{
    public function test_dependency_auditor_parses_confirmed_advisories_and_command_exit(): void
    {
        $this->app->bind(ProcessRunner::class, fn () => new class implements ProcessRunner
        {
            public function run(array $arguments, string $directory, int $timeout): array
            {
                Assert::assertSame(['composer', 'audit', '--locked', '--format=json', '--no-interaction'], $arguments);

                return ['exit_code' => 1, 'output' => '{"advisories":{"vendor/package":[{"advisoryId":"test","affectedVersions":"<1.0"}]}}'];
            }
        });
        self::assertSame(1, app(DependencyAuditor::class)->audit()['exit_code']);
        $this->artisan('security:dependencies-audit')->assertExitCode(1);
    }

    public function test_audit_infrastructure_failure_is_not_reported_as_clean(): void
    {
        $this->app->bind(ProcessRunner::class, fn () => new class implements ProcessRunner
        {
            public function run(array $arguments, string $directory, int $timeout): array
            {
                return ['exit_code' => 2, 'output' => '{}'];
            }
        });
        $this->expectException(\RuntimeException::class);
        app(DependencyAuditor::class)->audit();
    }

    public function test_process_runner_preserves_exit_code_without_shell_interpolation(): void
    {
        $result = (new SymfonyProcessRunner)->run([PHP_BINARY, '-r', 'fwrite(STDOUT,"ok"); exit(3);'], base_path(), 10);
        self::assertSame(['exit_code' => 3, 'output' => 'ok'], $result);
    }

    public function test_host_security_event_and_auth_event_never_store_credentials(): void
    {
        config(['security.incidents.driver' => 'database']);
        app(ApplicationReporter::class)->report(Request::create('/api'), new Finding('host.bola', 'authorization', 90, 1, 'object', false, ['password' => 'secret']));
        app(AuthenticationListener::class)->handle(new Failed('web', null, ['password' => 'private-password']));
        self::assertSame(2, DB::table('security_incidents')->count());
        foreach (DB::table('security_incidents')->pluck('payload') as $payload) {
            self::assertStringNotContainsString('private-password', $payload);
            self::assertStringNotContainsString('secret', $payload);
        } config(['security.enabled' => false]);
        app(ApplicationReporter::class)->report(Request::create('/api'), new Finding('host.bola', 'authorization', 90));
        self::assertSame(2, DB::table('security_incidents')->count());
    }
}
