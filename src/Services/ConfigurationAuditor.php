<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

final class ConfigurationAuditor
{
    public function audit(): array
    {
        $findings = [];
        $check = function (bool $bad, string $key, string $description, string $remediation, string $severity = 'high', string $certainty = 'confirmed') use (&$findings) {
            if ($bad) {
                $findings[] = ['severity' => $severity, 'configuration' => $key, 'description' => $description, 'remediation' => $remediation, 'verification' => 'Review effective configuration and test the deployed endpoint.', 'certainty' => $certainty];
            }
        };
        $check((bool) config('app.debug'), 'app.debug', 'Debug output enabled.', 'Disable APP_DEBUG in production.');
        $check(! config('app.key'), 'app.key', 'Application key missing.', 'Generate and securely provision an application key.');
        $check(! str_starts_with((string) config('app.url'), 'https://'), 'app.url', 'Application URL does not use HTTPS.', 'Set an HTTPS application URL and enforce TLS at ingress.');
        $check(! config('session.secure'), 'session.secure', 'Session secure-cookie flag disabled.', 'Enable secure cookies when using HTTPS.');
        $check(! config('session.http_only'), 'session.http_only', 'Session cookie accessible to JavaScript.', 'Enable http_only.');
        $check(! in_array(config('session.same_site'), ['lax', 'strict']), 'session.same_site', 'Cross-site cookie policy requires review.', 'Prefer lax/strict unless cross-site access is required.', 'medium');
        $check(config('queue.default') === 'sync' && config('security.incidents.queue'), 'queue.default', 'Security queue runs synchronously.', 'Configure a persistent queue and worker.', 'medium');
        $check(config('security.mode') === 'monitor', 'security.mode', 'Monitor mode does not enforce controls.', 'Review detections before enabling Protect.', 'low');
        $check(! is_file(public_path('index.php')), 'document_root', 'Public front controller cannot be verified.', 'Point document root exclusively at Laravel public/.', 'high', 'unverified');
        foreach (['.env', 'composer.json', '.git/config'] as $file) {
            $check(is_file(public_path($file)), 'public/'.$file, 'Sensitive resource exists inside public root.', 'Remove resource from public root and deny access at ingress.', 'critical');
        }
        try {
            ResponsePolicy::load();
        } catch (\Throwable) {
            $check(true, 'security.response', 'Response security configuration is invalid.', 'Validate response header, CSP, HSTS and body-inspection settings.');
        }
        try {
            IncidentRetentionPolicy::load();
        } catch (\Throwable) {
            $check(true, 'security.incidents', 'Incident retention configuration is invalid.', 'Validate retention bounds, archive capacity and explicit schedule settings.');
        }
        $check(true, 'infrastructure', 'Proxy trust, TLS, CDN rules and web server document root require deployment verification.', 'Use the deployment checklist.', 'medium', 'unverified');

        return $findings;
    }
}
