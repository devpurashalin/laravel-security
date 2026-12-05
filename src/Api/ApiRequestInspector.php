<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Api;

use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use Illuminate\Http\Request;

final class ApiRequestInspector
{
    public function inspect(RequestContext $context, array $settings): array
    {
        $request = $context->request;
        $findings = [];
        $type = strtolower(trim(explode(';', (string) $request->header('Content-Type'))[0]));
        $isJson = $type === 'application/json' || str_ends_with($type, '+json');
        $graphql = $settings['_security_graphql'] ?? [];
        $schemas = $settings['_security_schemas'] ?? [];
        $required = $settings['required_json'] ?? [];
        $globalMaximum = $this->integer(config('security.limits.body_bytes'), 1, 16777216);
        if (isset($settings['max_bytes'])) {
            $maximum = min($globalMaximum, $this->integer($settings['max_bytes'], 1, 16777216));
            if ($this->size($request, $maximum) > $maximum) {
                $findings[] = $this->finding('api.size', 'resource_usage');
            }
        }
        if (isset($settings['api_versions'])) {
            $versions = $settings['api_versions'];
            if (! is_array($versions) || count($versions) > 32 || array_filter($versions, fn ($v) => ! is_string($v) || strlen($v) > 64)) {
                throw new ControlUnavailable('api_policy');
            }
            if (! in_array($request->header(config('security.api.version_header')), $versions, true)) {
                $findings[] = $this->finding('api.version', 'protocol');
            }
        }
        $needsJson = $isJson || $schemas !== [] || $required !== [];
        if (! $needsJson && $graphql === []) {
            return $findings;
        }
        $maximum = min($globalMaximum, $this->integer(config('security.api.json_max_bytes'), 1, 1048576));
        $body = $this->body($request, $maximum);
        if (strlen($body) > $maximum || (int) $request->header('Content-Length', '0') > $maximum) {
            $findings[] = $this->finding('api.inspection_budget', 'resource_usage');

            return $findings;
        }
        $data = null;
        if ($request->isMethod('GET') && $graphql !== [] && ! $needsJson) {
            $query = $request->query('query');
            $variables = $request->query('variables', '{}');
            if (! is_string($query) || ! is_string($variables) || strlen((string) $request->server('QUERY_STRING', '')) > $maximum) {
                $findings[] = $this->finding('api.graphql', 'resource_usage');

                return $findings;
            }
            try {
                $data = (object) ['query' => $query, 'variables' => json_decode($variables, false, $this->integer(config('security.limits.json_depth'), 2, 128), JSON_THROW_ON_ERROR)];
                $nodes = $this->integer(config('security.api.json_max_nodes'), 1, 10000);
                if (! $this->bounded($data, $nodes)) {
                    $findings[] = $this->finding('api.json_nodes', 'resource_usage');

                    return $findings;
                }
            } catch (\JsonException) {
                $findings[] = $this->finding('api.graphql', 'resource_usage');

                return $findings;
            }
        }
        if ($needsJson) {
            if (! $isJson) {
                $findings[] = $this->finding('api.json_required', 'structure');

                return $findings;
            }
            try {
                $data = json_decode($body, false, $this->integer(config('security.limits.json_depth'), 2, 128), JSON_THROW_ON_ERROR);
            } catch (\JsonException $error) {
                // Preserve existing protocol actions unless an endpoint requires validation.
                $findings[] = ($schemas !== [] || $required !== [] || $graphql !== [])
                    ? $this->finding('api.json_invalid', 'structure')
                    : new Finding($error->getCode() === JSON_ERROR_DEPTH ? 'http.json_depth' : 'http.json', $error->getCode() === JSON_ERROR_DEPTH ? 'json_structure' : 'malformed_json', 60, 1, 'body');

                return $findings;
            }
            $nodes = $this->integer(config('security.api.json_max_nodes'), 1, 10000);
            if (! $this->bounded($data, $nodes)) {
                $findings[] = $this->finding('api.json_nodes', 'resource_usage');

                return $findings;
            }
            foreach ($required as $key) {
                if (! is_string($key)) {
                    throw new ControlUnavailable('api_policy');
                }
                if (! is_object($data) || ! property_exists($data, $key)) {
                    $findings[] = $this->finding('api.json_policy', 'structure');
                    break;
                }
            }
            foreach ($schemas as $schema) {
                if ((! is_array($schema) && ! is_bool($schema))) {
                    throw new ControlUnavailable('json_schema');
                }
                if (! app(LocalJsonSchema::class)->valid($data, $schema)) {
                    $findings[] = $this->finding('api.json_schema', 'structure');
                    break;
                }
            }
        }
        foreach ($graphql as $policy) {
            $limits = [];
            foreach (['max_depth' => [16, 32], 'max_tokens' => [2000, 10000], 'max_complexity' => [500, 5000]] as $key => [$default, $ceiling]) {
                $limits[$key] = $this->integer($policy[$key] ?? $default, 1, $ceiling);
            }
            $query = $type === 'application/graphql' ? $body : (is_object($data) ? ($data->query ?? null) : null);
            $variables = is_object($data) ? ($data->variables ?? new \stdClass) : new \stdClass;
            // Persisted queries must be expanded by trusted middleware before inspection.
            if (! is_string($query) || $query === '' || (! is_object($variables)) || ! app(GraphqlInspector::class)->valid($context, $query, (array) $variables, $limits)) {
                $findings[] = $this->finding('api.graphql', 'resource_usage');
                break;
            }
        }

        return $findings;
    }

    private function integer(mixed $value, int $minimum, int $maximum): int
    {
        if (! is_int($value) || $value < $minimum || $value > $maximum) {
            throw new ControlUnavailable('api_policy');
        }

        return $value;
    }

    private function bounded(mixed $value, int &$remaining): bool
    {
        if (--$remaining < 0) {
            return false;
        }
        if (is_object($value) || is_array($value)) {
            foreach ($value as $child) {
                if (! $this->bounded($child, $remaining)) {
                    return false;
                }
            }
        }

        return true;
    }

    private function size(Request $request, int $maximum): int
    {
        return max((int) $request->header('Content-Length', '0'), strlen($this->body($request, $maximum)));
    }

    private function body(Request $request, int $maximum): string
    {
        $stream = $request->getContent(true);
        if (! is_resource($stream)) {
            return '';
        }
        try {
            $body = stream_get_contents($stream, $maximum + 1);
            if ($body === false) {
                throw new ControlUnavailable('request_body');
            }

            return $body;
        } finally {
            if (! rewind($stream)) {
                throw new ControlUnavailable('request_body');
            }
        }
    }

    private function finding(string $rule, string $category): Finding
    {
        return new Finding($rule, $category, 80, 1, 'body', true);
    }
}
