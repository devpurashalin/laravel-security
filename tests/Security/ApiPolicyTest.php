<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\GraphqlSchemaProvider;
use DevpuraShalin\Security\Contracts\RequestPolicyResolver;
use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Tests\TestCase;
use GraphQL\Type\Definition\ObjectType;
use GraphQL\Type\Definition\Type;
use GraphQL\Type\Schema;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

final class ApiPolicyTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        Route::get('/api/orders', fn () => 'query executed');
        Route::post('/api/orders', fn () => 'controller executed');
    }

    private function policy(array $settings): void
    {
        config(['security.mode' => 'protect', 'security.policies' => ['/api/*' => $settings]]);
    }

    public function test_endpoint_byte_limit_checks_actual_body_and_preserves_it_for_the_host(): void
    {
        $this->policy(['max_bytes' => 8]);
        Route::post('/api/echo', fn (Request $request) => $request->getContent());
        $this->call('POST', '/api/echo', [], [], [], ['CONTENT_TYPE' => 'text/plain'], '12345678')->assertOk()->assertContent('12345678');
        $this->call('POST', '/api/echo', [], [], [], ['CONTENT_TYPE' => 'text/plain'], '123456789')->assertForbidden();
    }

    public function test_invalid_required_byte_limit_fails_closed(): void
    {
        $this->policy(['max_bytes' => '8']);
        $this->postJson('/api/orders', ['amount' => 1])->assertStatus(503);
    }

    public function test_json_schema_validates_types_properties_and_local_references(): void
    {
        $this->policy(['json_schema' => ['$defs' => ['amount' => ['type' => 'integer', 'minimum' => 1]], 'type' => 'object', 'properties' => ['amount' => ['$ref' => '#/$defs/amount']], 'required' => ['amount'], 'additionalProperties' => false]]);
        $this->postJson('/api/orders', ['amount' => 1])->assertOk();
        $this->postJson('/api/orders', ['amount' => '1'])->assertForbidden();
        $this->postJson('/api/orders', ['amount' => 1, 'secret' => 'never persist this'])->assertForbidden();
        $this->postJson('/api/orders', [])->assertForbidden();
    }

    public function test_schema_requires_json_and_cannot_read_remote_or_local_files(): void
    {
        foreach (['https://127.0.0.1/schema', 'file:///etc/passwd', '#/$defs/cycle'] as $reference) {
            $this->policy(['json_schema' => ['$defs' => ['cycle' => ['$ref' => '#/$defs/cycle']], '$ref' => $reference]]);
            $this->postJson('/api/orders', ['amount' => 1])->assertStatus(503);
        }
        $this->policy(['json_schema' => ['type' => 'object']]);
        $this->call('POST', '/api/orders', [], [], [], ['CONTENT_TYPE' => 'text/plain'], '{}')->assertForbidden();
    }

    public function test_tenant_schema_cannot_replace_the_global_schema_or_version_policy(): void
    {
        $this->policy(['json_schema' => ['type' => 'object', 'required' => ['amount']], 'api_versions' => ['v2']]);
        app()->bind(RequestPolicyResolver::class, fn () => new class implements RequestPolicyResolver
        {
            public function resolve(RequestContext $context): array
            {
                return ['json_schema' => true, 'api_versions' => ['v1', 'v2']];
            }
        });
        $this->withHeader('X-API-Version', 'v2')->postJson('/api/orders', ['amount' => 1])->assertOk();
        $this->withHeader('X-API-Version', 'v1')->postJson('/api/orders', ['amount' => 1])->assertForbidden();
        $this->withHeader('X-API-Version', 'v2')->postJson('/api/orders', ['other' => 1])->assertForbidden();
    }

    public function test_json_width_and_full_body_budgets_are_enforced(): void
    {
        $this->policy([]);
        config(['security.api.json_max_nodes' => 3]);
        $this->postJson('/api/orders', ['a' => 1, 'b' => 2])->assertOk();
        $this->postJson('/api/orders', ['a' => 1, 'b' => 2, 'c' => 3])->assertForbidden();
        config(['security.api.json_max_nodes' => 2000, 'security.api.json_max_bytes' => 20]);
        $this->postJson('/api/orders', ['a' => str_repeat('a', 30)])->assertForbidden();
    }

    public function test_required_json_policy_does_not_silently_accept_a_truncated_prefix(): void
    {
        $this->policy(['required_json' => ['amount']]);
        $this->postJson('/api/orders', ['amount' => str_repeat('x', 33000)])->assertForbidden();
    }

    public function test_graphql_parser_checks_depth_tokens_fragments_and_expanded_work(): void
    {
        $this->policy(['graphql' => ['max_depth' => 2, 'max_complexity' => 8, 'max_tokens' => 100]]);
        $this->postJson('/api/orders', ['query' => '{ orders { id } }'])->assertOk();
        $this->postJson('/api/orders', ['query' => '{ orders { user { id } } }'])->assertForbidden();
        $this->postJson('/api/orders', ['query' => '{ ...Loop } fragment Loop on Query { ...Loop }'])->assertForbidden();
        $this->postJson('/api/orders', ['query' => '{ ...Missing }'])->assertForbidden();
        $this->postJson('/api/orders', ['query' => '{ a ...F ...F ...F } fragment F on Query { a b c }'])->assertForbidden();
        $this->postJson('/api/orders', ['query' => 'not a graphql query'])->assertForbidden();
        $this->postJson('/api/orders', ['extensions' => ['persistedQuery' => ['sha256Hash' => str_repeat('a', 64)]]])->assertForbidden();
    }

    public function test_graphql_raw_body_and_monitor_semantics(): void
    {
        $this->policy(['graphql' => ['max_depth' => 1]]);
        $this->call('POST', '/api/orders', [], [], [], ['CONTENT_TYPE' => 'application/graphql'], '{ ping }')->assertOk();
        config(['security.mode' => 'monitor']);
        $this->postJson('/api/orders', ['query' => '{ orders { id } }'])->assertOk();
    }

    public function test_graphql_trusted_schema_uses_native_complexity_functions_without_execution(): void
    {
        $this->policy(['graphql' => ['max_complexity' => 5]]);
        app()->bind(GraphqlSchemaProvider::class, fn () => new class implements GraphqlSchemaProvider
        {
            public function schema(RequestContext $context): Schema
            {
                return new Schema(['query' => new ObjectType(['name' => 'Query', 'fields' => [
                    'ping' => ['type' => Type::string(), 'resolve' => fn () => throw new \RuntimeException('Must not execute')],
                    'orders' => ['type' => Type::string(), 'args' => ['first' => Type::int()], 'complexity' => fn (int $children, array $args) => $children + ($args['first'] ?? 1)],
                ]])]);
            }
        });
        $this->postJson('/api/orders', ['query' => '{ ping }'])->assertOk();
        $this->postJson('/api/orders', ['query' => 'query ($n:Int) { orders(first:$n) }', 'variables' => ['n' => 4]])->assertOk();
        $this->postJson('/api/orders', ['query' => 'query ($n:Int) { orders(first:$n) }', 'variables' => ['n' => 6]])->assertForbidden();
        $this->postJson('/api/orders', ['query' => '{ unknown }'])->assertForbidden();
    }

    public function test_graphql_get_query_parameters_have_the_same_resource_limits(): void
    {
        $this->policy(['graphql' => ['max_depth' => 1]]);
        $this->get('/api/orders?'.http_build_query(['query' => '{ ping }']))->assertOk();
        $this->get('/api/orders?'.http_build_query(['query' => '{ orders { id } }']))->assertForbidden();
        $this->get('/api/orders?'.http_build_query(['query' => '{ ping }', 'variables' => 'invalid']))->assertForbidden();
    }

    public function test_schema_pattern_resource_failure_is_closed_and_php_limits_are_restored(): void
    {
        $this->policy(['json_schema' => ['type' => 'object', 'patternProperties' => ['^(a+)+$' => ['type' => 'integer']]]]);
        $previous = ini_get('pcre.backtrack_limit');
        $this->postJson('/api/orders', [str_repeat('a', 100).'!' => 1])->assertStatus(503);
        self::assertSame($previous, ini_get('pcre.backtrack_limit'));
        $this->policy(['json_schema' => ['type' => 'object', 'properties' => ['amount' => ['type' => 'string', 'pattern' => '^[0-9]+$']]]]);
        $this->postJson('/api/orders', ['amount' => '123'])->assertOk();
        $this->postJson('/api/orders', ['amount' => 'abc'])->assertForbidden();
        $this->policy(['json_schema' => ['type' => 'object', 'properties' => ['amount' => ['type' => 'string', 'pattern' => '123']]]]);
        $this->postJson('/api/orders', ['amount' => '123'])->assertOk();
    }

    public function test_exact_api_policy_treats_router_equivalent_trailing_slashes_equally(): void
    {
        foreach (['/api/orders/', '/api/orders[/]', '/api/orders\\/'] as $pattern) {
            config(['security.mode' => 'protect', 'security.policies' => [$pattern => ['json_schema' => ['type' => 'object', 'required' => ['amount']]]]]);
            $this->postJson('/api/orders', ['other' => 1])->assertForbidden();
            $this->postJson('/api/orders/', ['other' => 1])->assertForbidden();
        }
    }

    public function test_canonical_context_uses_router_relative_path_for_subdirectory_installations(): void
    {
        $request = Request::create('/sub/index.php/api/orders/', 'POST', server: ['SCRIPT_NAME' => '/sub/index.php', 'SCRIPT_FILENAME' => '/srv/sub/index.php']);
        self::assertSame('/api/orders', RequestContext::from($request, app(TenantResolver::class), app(Redactor::class), false)->path);
    }
}
