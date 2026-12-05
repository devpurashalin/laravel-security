<?php

namespace DevpuraShalin\Security\Tests\Feature;

use DevpuraShalin\Security\Contracts\RuntimeModeStore;
use DevpuraShalin\Security\Services\State;
use DevpuraShalin\Security\Tests\TestCase;

final class CommandTest extends TestCase
{
    public function test_versioned_mode_commands_validate_and_reject_stale_administrative_updates(): void
    {
        $this->artisan('security:mode', ['value' => 'bad', '--force' => true])->assertExitCode(1);
        $this->artisan('security:mode', ['value' => 'protect', '--revision' => '-1', '--force' => true])->assertExitCode(2);
        $initial = app(RuntimeModeStore::class)->snapshot();
        $this->artisan('security:mode', ['value' => 'protect', '--revision' => (string) $initial['revision'], '--force' => true, '--json' => true])->assertExitCode(0);
        $this->artisan('security:mode', ['value' => 'disabled', '--revision' => (string) $initial['revision'], '--force' => true])->assertExitCode(1);
        self::assertSame('protect', app(State::class)->mode());
        $this->artisan('security:mode-history', ['--json' => true])->assertExitCode(0);
        $this->artisan('security:mode-reset', ['--force' => true, '--json' => true])->assertExitCode(0);
        self::assertSame('monitor', app(State::class)->mode());
    }

    public function test_operational_commands_and_validation(): void
    {
        foreach (['health', 'incidents', 'report', 'rules', 'blocked', 'mode'] as $op) {
            $this->artisan('security:'.$op)->assertExitCode(0);
        }
        foreach (['enable', 'disable'] as $op) {
            $this->artisan('security:'.$op, ['--force' => true])->assertExitCode(0);
        }
        self::assertSame('disabled', app(State::class)->mode());
        $this->artisan('security:cache-clear', ['--force' => true])->assertExitCode(0);
        self::assertSame('monitor', app(State::class)->mode());
        $this->artisan('security:trust', ['value' => '192.0.2.1', '--force' => true])->assertExitCode(0);
        $this->artisan('security:untrust', ['value' => '192.0.2.1', '--force' => true])->assertExitCode(0);
        $this->artisan('security:block', ['value' => '192.0.2.1', '--seconds' => '-1', '--force' => true])->assertExitCode(2);
        $this->artisan('security:mode', ['value' => 'protect'])->expectsConfirmation('Confirm mode?', false)->assertExitCode(1);
        config(['app.debug' => true]);
        $this->artisan('security:audit')->assertExitCode(1);
        $this->artisan('security:diagnose')->assertExitCode(1);
    }

    public function test_integrity_commands_approve_baseline_and_detect_changes(): void
    {
        $dir = base_path('shield-command-fixture');
        mkdir($dir);
        file_put_contents($dir.'/a', 'a');
        config(['security.integrity.paths' => ['shield-command-fixture']]);
        try {
            $this->artisan('security:integrity-baseline', ['--force' => true])->assertExitCode(0);
            $this->artisan('security:integrity-scan')->assertExitCode(0);
            file_put_contents($dir.'/a', 'b');
            $this->artisan('security:integrity-scan')->assertExitCode(1);
        } finally {
            unlink($dir.'/a');
            rmdir($dir);
        }
    }
}
