<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Detectors;

use DevpuraShalin\Security\Contracts\Detector;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\RequestContext;
use Symfony\Component\HttpFoundation\Exception\SuspiciousOperationException;

final class ProtocolMetadataDetector implements Detector
{
    public function inspect(RequestContext $context): iterable
    {
        $request = $context->request;
        $uri = substr($request->getRequestUri(), 0, (int) config('security.limits.path_bytes') + (int) config('security.limits.inspect_bytes'));
        if (preg_match('/%(?![a-f0-9]{2})/i', $uri) || preg_match('/[\x00-\x1f\x7f]/', $uri)) {
            yield new Finding('http.encoding', 'invalid_encoding', 80, 1, 'uri', true);
        }
        $lengths = $request->headers->all('content-length');
        if (count(array_unique($lengths)) > 1 || isset($lengths[0]) && ! ctype_digit($lengths[0]) || $lengths && $request->headers->has('transfer-encoding')) {
            yield new Finding('http.parser_metadata', 'parser_inconsistency', 100, 1, 'headers', true);
        }
        $headers = array_slice($request->headers->all(), 0, (int) config('security.limits.headers'), true);
        foreach ($headers as $values) {
            foreach (array_slice($values, 0, 10) as $value) {
                if (strpbrk(substr((string) $value, 0, (int) config('security.limits.header_bytes')), "\r\n\0") !== false) {
                    yield new Finding('http.header_control', 'protocol', 100, 1, 'headers', true);

                    return;
                }
            }
        }
        $hosts = config('security.hosts', []);
        try {
            $host = $request->getHost();
        } catch (SuspiciousOperationException) {
            yield new Finding('http.host', 'host_policy', 100, 1, 'host', true);

            return;
        }
        if ($hosts) {
            $valid = false;
            foreach ($hosts as $pattern) {
                if (fnmatch(strtolower($pattern), strtolower($host))) {
                    $valid = true;
                    break;
                }
            }
            if (! $valid) {
                yield new Finding('http.host', 'host_policy', 100, 1, 'host', true);
            }
        }
    }
}
