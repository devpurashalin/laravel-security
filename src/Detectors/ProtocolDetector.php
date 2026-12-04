<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Detectors;

use DevpuraShalin\Security\Contracts\Detector;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\RequestContext;

final class ProtocolDetector implements Detector
{
    public function inspect(RequestContext $c): iterable
    {
        $r = $c->request;
        $limits = config('security.limits');
        if (! in_array($r->method(), config('security.methods'))) {
            yield new Finding('http.method', 'protocol', 80, 1, 'method', true);
        }
        $declared = (int) $r->header('Content-Length', '0');
        $stream = $r->getContent(true);
        $body = is_resource($stream) ? stream_get_contents($stream, $limits['body_bytes'] + 1) : '';
        if (is_resource($stream)) {
            rewind($stream);
        }
        $size = max($declared, strlen((string) $body));
        if ($size > $limits['body_bytes']) {
            yield new Finding('http.size', 'size', 100, 1, 'body', true);
        }
        if (count($r->headers->all()) > $limits['headers'] || strlen($r->headers->__toString()) > $limits['header_bytes']) {
            yield new Finding('http.headers', 'protocol', 90, 1, 'headers', true);
        }
        $type = strtolower(explode(';', (string) $r->header('Content-Type'))[0]);
        if ($size > 0 && $type !== '' && ! in_array($type, config('security.content_types'))) {
            yield new Finding('http.content_type', 'protocol', 55, 1, 'headers');
        }
        if ($type === 'application/json' && $size <= $limits['inspect_bytes']) {
            try {
                json_decode((string) $body, true, $limits['json_depth'], JSON_THROW_ON_ERROR);
            } catch (\JsonException) {
                yield new Finding('http.json', 'malformed_json', 60, 1, 'body');
            }
        }
        $query = (string) $r->server('QUERY_STRING', '');
        $parts = explode('&', substr($query, 0, $limits['inspect_bytes']));
        if (count($parts) > $limits['parameters']) {
            yield new Finding('http.parameters', 'structure', 80, 1, 'query', true);
        }
        $keys = [];
        foreach ($parts as $part) {
            $key = urldecode(explode('=', $part, 2)[0]);
            if ($key !== '' && isset($keys[$key]) && ! str_contains($key, '[')) {
                yield new Finding('http.pollution', 'parameter_pollution', 40, .8, 'query');
                break;
            } $keys[$key] = true;
        }
    }
}
