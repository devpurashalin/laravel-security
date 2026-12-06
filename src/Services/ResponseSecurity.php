<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

use DevpuraShalin\Security\Contracts\CspNonceResolver;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Support\PathMatcher;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\BinaryFileResponse;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\StreamedResponse;

final class ResponseSecurity
{
    /** @var \WeakMap<Request, bool> No response bodies, identities or nonce values are retained. */
    private \WeakMap $inspected;

    public function __construct(private CspNonceResolver $nonces, private OperationalReporter $reporter)
    {
        $this->inspected = new \WeakMap;
    }

    public function apply(Request $request, Response $response): Response
    {
        try {
            $policy = ResponsePolicy::load();
            foreach ($policy['headers'] as $name => $value) {
                $this->set($response, $name, $value, $policy['overwrite']);
            }
            if ($policy['csp']['enabled']) {
                $name = $policy['csp']['report_only'] ? 'Content-Security-Policy-Report-Only' : 'Content-Security-Policy';
                if ($policy['overwrite'] || ! $response->headers->has($name)) {
                    $response->headers->set($name, $this->csp($request, $policy['csp']['directives']));
                }
            }
            if ($policy['hsts']['enabled'] && $request->isSecure()) {
                $value = 'max-age='.$policy['hsts']['max_age'].($policy['hsts']['subdomains'] ? '; includeSubDomains' : '').($policy['hsts']['preload'] ? '; preload' : '');
                $this->set($response, 'Strict-Transport-Security', $value, $policy['overwrite']);
            }
            if ($policy['cache']['enabled'] && ($request->attributes->get('_security_sensitive_response') === true || $this->matches($request, $policy['cache']['paths']))) {
                $this->set($response, 'Cache-Control', 'no-store, private', $policy['overwrite'] || $policy['cache']['overwrite']);
            }
            foreach ($policy['remove'] as $name) {
                $response->headers->remove($name);
            }
        } catch (\Throwable $error) {
            $this->reporter->error('response.policy_unavailable', $error);
            $this->set($response, 'X-Content-Type-Options', 'nosniff', false);
            if (config('security.response.csp.enabled') === true) {
                $name = config('security.response.csp.report_only', true) === true ? 'Content-Security-Policy-Report-Only' : 'Content-Security-Policy';
                $this->set($response, $name, "default-src 'none'; base-uri 'none'; frame-ancestors 'none'", config('security.response.overwrite') === true);
            }
        }

        return $response;
    }

    /** @return list<Finding> */
    public function findings(Request $request, #[\SensitiveParameter] Response $response): array
    {
        $this->inspected[$request] = true;
        try {
            $policy = ResponsePolicy::load();
            $findings = $policy['audit'] ? $this->audit($request, $response) : [];
            if (! $policy['inspect'] || $response instanceof StreamedResponse || $response instanceof BinaryFileResponse || $this->matches($request, $policy['except'])) {
                return $findings;
            }
            $encoding = strtolower($response->headers->get('Content-Encoding', 'identity'));
            $type = strtolower(explode(';', $response->headers->get('Content-Type', ''))[0]);
            if ($encoding !== 'identity' || (! str_starts_with($type, 'text/') && ! in_array($type, ['application/json', 'application/xml'], true) && ! str_ends_with($type, '+json') && ! str_ends_with($type, '+xml'))) {
                return $findings;
            }
            $body = $response->getContent();
            if (! is_string($body) || strlen($body) > $policy['max_bytes']) {
                return $findings;
            }
            $secret = preg_match('~\b(?:APP_KEY|DB_PASSWORD|AWS_SECRET_ACCESS_KEY)\b[\x22\x27]?\s{0,16}[:=]\s{0,16}[\x22\x27]?([^\s<>\x22\x27]{1,256})~i', $body, $match)
                && ! in_array(strtolower($match[1]), ['[redacted]', '[hidden]'], true);
            if ($secret || preg_match('/-----BEGIN(?: RSA| EC| DSA| OPENSSH| ENCRYPTED)? PRIVATE KEY-----|SQLSTATE\[[A-Za-z0-9]{1,16}\]/', $body)) {
                $findings[] = new Finding('response.disclosure', 'information_disclosure', 90, .9, 'response');
            }
            if (preg_match('~Stack trace:\s{0,32}\#0\b|"trace"\s{0,16}:\s{0,16}\[\s{0,16}\{\s{0,16}"file"\s{0,16}:~', $body)) {
                $findings[] = new Finding('response.debug', 'information_disclosure', 70, .85, 'response');
            }

            return $findings;
        } catch (\Throwable $error) {
            $this->reporter->error('response.inspection_unavailable', $error);

            return [];
        }
    }

    public function wasInspected(Request $request): bool
    {
        return $this->inspected[$request] ?? false;
    }

    public function finish(Request $request): void
    {
        unset($this->inspected[$request]);
    }

    private function csp(Request $request, array $directives): string
    {
        $nonce = null;
        $needed = false;
        foreach ($directives as $values) {
            $needed = $needed || in_array("'nonce-{nonce}'", $values, true);
        }
        if ($needed) {
            try {
                $nonce = $this->nonces->resolve($request);
                if (! is_string($nonce) || strlen($nonce) > 128 || ! preg_match('~^[A-Za-z0-9+/_-]{16,126}={0,2}$~D', $nonce)) {
                    throw new \RuntimeException('Required trusted CSP nonce unavailable.');
                }
            } catch (\Throwable $error) {
                $nonce = null;
                $this->reporter->error('response.nonce_unavailable', $error);
            }
        }
        $parts = [];
        foreach ($directives as $name => $values) {
            if (in_array("'nonce-{nonce}'", $values, true)) {
                $values = $nonce === null ? ["'none'"] : array_map(static fn ($value) => $value === "'nonce-{nonce}'" ? "'nonce-".$nonce."'" : $value, $values);
            }
            $parts[] = $name.($values === [] ? '' : ' '.implode(' ', $values));
        }
        $result = implode('; ', $parts);
        if (strlen($result) > 8192) {
            throw new \RuntimeException('Resolved CSP exceeds its header budget.');
        }

        return $result;
    }

    private function matches(Request $request, array $patterns): bool
    {
        if ($patterns === []) {
            return false;
        }
        $path = RequestContext::canonicalPathFor($request);
        foreach ($patterns as $pattern) {
            if (PathMatcher::matches($pattern, $path)) {
                return true;
            }
        }

        return false;
    }

    private function set(Response $response, string $name, string $value, bool $overwrite): void
    {
        if ($overwrite || ! $response->headers->has($name)) {
            $response->headers->set($name, $value);
        }
    }

    private function audit(Request $request, Response $response): array
    {
        $findings = [];
        if ($response->headers->get('X-Content-Type-Options') !== 'nosniff') {
            $findings[] = new Finding('response.header.nosniff', 'information_disclosure', 20, 1, 'response');
        }
        foreach (['Server', 'X-Powered-By', 'X-AspNet-Version'] as $name) {
            if ($response->headers->has($name)) {
                $findings[] = new Finding('response.header.server', 'information_disclosure', 15, .8, 'response');
                break;
            }
        }
        if ($request->isSecure() && ! $response->headers->has('Strict-Transport-Security')) {
            $findings[] = new Finding('response.header.hsts', 'information_disclosure', 15, .8, 'response');
        }
        if (str_contains(strtolower($response->headers->get('Content-Type', '')), 'text/html') && ! $response->headers->has('Content-Security-Policy')) {
            $findings[] = new Finding($response->headers->has('Content-Security-Policy-Report-Only') ? 'response.header.csp_report_only' : 'response.header.csp_missing', 'information_disclosure', 20, .8, 'response');
        }

        return $findings;
    }
}
