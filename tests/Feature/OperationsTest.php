<?php

namespace DevpuraShalin\Security\Tests\Feature;

use DevpuraShalin\Security\Firewall\Firewall;
use DevpuraShalin\Security\Services\ConfigurationAuditor;
use DevpuraShalin\Security\Services\IncidentScope;
use DevpuraShalin\Security\Services\IntegrityScanner;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Support\Facades\DB;

final class OperationsTest extends TestCase
{
    public function test_integrity_added_modified_deleted_and_symlink_exclusion(): void
    {
        $dir = base_path('shield-fixture');
        mkdir($dir);
        file_put_contents($dir.'/a.php', 'before');
        file_put_contents($dir.'/deleted.php', 'data');
        symlink('/etc/passwd', $dir.'/link');
        config(['security.integrity.paths' => ['shield-fixture']]);
        try {
            $scanner = app(IntegrityScanner::class);
            self::assertSame(2, $scanner->baseline());
            file_put_contents($dir.'/a.php', 'after');
            unlink($dir.'/deleted.php');
            file_put_contents($dir.'/added.php', 'new');
            $changes = $scanner->scan();
            self::assertSame(['shield-fixture/a.php' => 'modified', 'shield-fixture/added.php' => 'added', 'shield-fixture/deleted.php' => 'deleted'], $changes);
            self::assertSame(3, DB::table('security_integrity_changes')->count());
        } finally {
            foreach (glob($dir.'/*') as $file) {
                unlink($file);
            } rmdir($dir);
        }
    }

    public function test_audit_never_outputs_key(): void
    {
        config(['app.debug' => true, 'app.key' => 'super-secret-key']);
        $data = app(ConfigurationAuditor::class)->audit();
        self::assertStringNotContainsString('super-secret-key', json_encode($data));
        self::assertContains('app.debug', array_column($data, 'configuration'));
    }

    public function test_user_token_and_tenant_restrictions(): void
    {
        $f = app(Firewall::class);
        $f->block('token', 'fingerprint', 30, 'tenant-a');
        self::assertTrue($f->restricted('token', 'fingerprint', 'tenant-a'));
        self::assertFalse($f->restricted('token', 'fingerprint', 'tenant-b'));
        $f->unblock('token', 'fingerprint', 'tenant-a');
        self::assertFalse($f->restricted('token', 'fingerprint', 'tenant-a'));
    }

    public function test_cidr_and_trusted_addresses(): void
    {
        config(['security.firewall.blocked' => ['2001:db8::/32', '192.0.2.0/24']]);
        $f = app(Firewall::class);
        self::assertTrue($f->restricted('ip', '2001:db8::1'));
        self::assertTrue($f->restricted('ip', '192.0.2.5'));
        self::assertFalse($f->restricted('ip', '198.51.100.1'));
        $f->trust('192.0.2.5', true);
        self::assertTrue($f->trusted('192.0.2.5'));
        $f->trust('192.0.2.5', false);
        self::assertFalse($f->trusted('192.0.2.5'));
    }

    public function test_pruning_requires_force_and_preserves_recent_rows(): void
    {
        DB::table('security_incidents')->insert(['id' => 'old', 'application_scope' => IncidentScope::application(), 'score' => 20, 'action' => 'monitor', 'payload' => '{}', 'status' => 'open', 'first_seen' => now()->subDays(40), 'last_seen' => now()->subDays(40)]);
        $this->artisan('security:prune')->expectsConfirmation('Confirm prune?', false)->assertExitCode(1);
        self::assertSame(1, DB::table('security_incidents')->count());
        $this->artisan('security:prune', ['--force' => true])->assertExitCode(0);
        self::assertSame(0, DB::table('security_incidents')->count());
    }

    public function test_restriction_keys_cannot_collide_across_tenants_and_normalize_ipv6(): void
    {
        $f = app(Firewall::class);
        $f->block('user', 'c', 30, 'a:b');
        self::assertFalse($f->restricted('user', 'b:c', 'a'));
        $f->block('ip', '2001:0db8:0:0:0:0:0:1', 30);
        self::assertTrue($f->restricted('ip', '2001:db8::1'));
        $f->unblock('ip', '2001:db8::1');
        self::assertFalse($f->restricted('ip', '2001:0db8::1'));
    }
}
