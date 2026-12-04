<?php

namespace DevpuraShalin\Security\Tests\Unit;

use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Detectors\SensitiveResourceDetector;
use DevpuraShalin\Security\Facades\SecurityShield;
use DevpuraShalin\Security\Firewall\Firewall;
use DevpuraShalin\Security\Services\IntegrityScanner;
use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Services\SignedPolicyVerifier;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Http\Request;

final class EdgeTest extends TestCase
{
    public function test_finding_rejects_invalid_scores(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new Finding('x', 'x', 101);
    }

    public function test_redactor_limits_and_missing_privacy_key(): void
    {
        $r = new Redactor;
        $data = 'x';
        for ($i = 0; $i < 10; $i++) {
            $data = ['nested' => $data];
        } self::assertStringContainsString('[depth limit]', json_encode($r->clean($data)));
        config(['security.privacy.key' => null]);
        $this->expectException(\RuntimeException::class);
        $r->fingerprint('test');
    }

    public function test_facade_registers_detector_and_explicit_paths(): void
    {
        SecurityShield::register(new SensitiveResourceDetector);
        config(['security.protected.paths' => ['/private/*']]);
        $context = RequestContext::from(Request::create('/private/secrets'), app(TenantResolver::class), app(Redactor::class));
        self::assertNotEmpty(SecurityShield::inspect($context));
    }

    public function test_permanent_restrictions_and_listing(): void
    {
        $f = app(Firewall::class);
        $f->block('ip', '192.0.2.1', 0);
        self::assertTrue($f->restricted('ip', '192.0.2.1'));
        self::assertSame(0, $f->entries()[0]['expires']);
        $f->unblock('ip', '192.0.2.1');
        self::assertSame([], $f->entries());
    }

    public function test_invalid_restriction_type(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        app(Firewall::class)->block('unknown', 'id', 10);
    }

    public function test_invalid_restriction_ip(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        app(Firewall::class)->block('ip', 'bad', 10);
    }

    public function test_integrity_scan_requires_baseline(): void
    {
        $this->expectException(\RuntimeException::class);
        app(IntegrityScanner::class)->scan();
    }

    public function test_integrity_rejects_outside_root(): void
    {
        config(['security.integrity.paths' => ['/../../../../../../../etc']]);
        $this->expectException(\RuntimeException::class);
        app(IntegrityScanner::class)->inventory();
    }

    public function test_signed_policy_expired_unknown_fields_and_invalid_rule(): void
    {
        $keys = sodium_crypto_sign_keypair();
        foreach ([['expires' => 1], ['extra' => 'unsafe'], ['disabled_rules' => ['invalid rule']]] as $override) {
            $policy = array_replace(['application' => config('security.application'), 'version' => 1, 'expires' => time() + 60, 'disabled_rules' => []], $override);
            $data = json_encode($policy);
            $sig = base64_encode(sodium_crypto_sign_detached($data, sodium_crypto_sign_secretkey($keys)));
            try {
                app(SignedPolicyVerifier::class)->accept($data, $sig, base64_encode(sodium_crypto_sign_publickey($keys)));
                self::fail('Invalid policy accepted');
            } catch (\RuntimeException) {
                self::assertTrue(true);
            }
        }
    }
}
