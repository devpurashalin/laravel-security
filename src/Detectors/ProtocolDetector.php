<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Detectors;

use DevpuraShalin\Security\Contracts\Detector;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Support\JsonKeys;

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
                if ((new JsonKeys)->duplicates((string) $body)) {
                    yield new Finding('http.json_duplicates', 'parser_inconsistency', 60, 1, 'body');
                }
            } catch (\JsonException $error) {
                yield new Finding($error->getCode() === JSON_ERROR_DEPTH ? 'http.json_depth' : 'http.json', $error->getCode() === JSON_ERROR_DEPTH ? 'json_structure' : 'malformed_json', 60, 1, 'body');
            }
        }
        $components = ['query' => (string) $r->server('QUERY_STRING', '')];
        if ($type === 'application/x-www-form-urlencoded') {
            $components['body'] = (string) $body;
        }
        foreach ($components as $component => $encoded) {
            $parts = $encoded === '' ? [] : explode('&', substr($encoded, 0, $limits['inspect_bytes']));
            if (count($parts) > $limits['parameters']) {
                yield new Finding('http.parameters', 'structure', 80, 1, $component, true);
            }
            $keys = [];
            foreach ($parts as $part) {
                $key = urldecode(explode('=', $part, 2)[0]);
                if (! str_contains($key, '[')) {
                    $key = str_replace(['.', ' '], '_', $key);
                }
                if ($key !== '' && isset($keys[$key]) && ! str_contains($key, '[')) {
                    yield new Finding('http.pollution', 'parameter_pollution', 40, .8, $component);
                    break;
                }
                $keys[$key] = true;
            }
        }
    }
}
