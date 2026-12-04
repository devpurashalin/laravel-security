<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Contracts\TenantResolver;
use DevpuraShalin\Security\Data\RequestContext;
use DevpuraShalin\Security\Detectors\SensitiveResourceDetector;
use DevpuraShalin\Security\Detectors\StructuredInputDetector;
use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Support\JsonKeys;
use DevpuraShalin\Security\Support\PathMatcher;
use DevpuraShalin\Security\Support\SqlIndicators;
use DevpuraShalin\Security\Tests\TestCase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\DataProvider;

final class StructuredDetectionTest extends TestCase
{
    protected function defineRoutes($router): void
    {
        Route::any('/api/query', fn () => 'ok');
    }

    private function findings(string $body, string $uri = '/api/query'): array
    {
        $request = Request::create($uri, 'POST', [], [], [], ['CONTENT_TYPE' => 'application/json'], $body);
        $context = RequestContext::from($request, app(TenantResolver::class), app(Redactor::class));

        return array_map(fn ($finding) => $finding->rule, iterator_to_array((new StructuredInputDetector)->inspect($context)));
    }

    public static function indicators(): array
    {
        return [
            ['{"filter":{"password":{"$ne":""}}}', 'input.nosql_operator'],
            ['<!DOCTYPE note [<!ENTITY xxe SYSTEM "file:///not-read">]><note>&xxe;</note>', 'input.xml_entities'],
            ['*)(|(uid=*))', 'input.ldap'],
            ['{{ user.__class__.__mro__ }}', 'input.template_object'],
            ['<?php system("never-executed");', 'input.php_code'],
        ];
    }

    #[DataProvider('indicators')]
    public function test_structured_indicators_are_identified_without_executing_payloads(string $body, string $rule): void
    {
        self::assertContains($rule, $this->findings($body));
    }

    public function test_operator_text_is_not_treated_as_a_query_operator(): void
    {
        self::assertSame([], $this->findings('{"message":"Example: $ne is an operator", "price":20}'));
        self::assertContains('input.nosql_operator', $this->findings('', '/api/query?filter[%24where]=example'));
        self::assertContains('input.remote_inclusion', $this->findings('', '/api/query?template=https%3A%2F%2Fexample.test%2Ftemplate'));
    }

    public function test_sql_lexer_ignores_comments_and_suppresses_plain_language_false_positives(): void
    {
        $lexer = new SqlIndicators;
        self::assertTrue($lexer->suspicious('UNION/**/ALL/* comment */SELECT name'));
        self::assertTrue($lexer->suspicious("OR 'same' = 'same'"));
        self::assertTrue($lexer->suspicious('sleep /* comment */ (3)'));
        self::assertFalse($lexer->suspicious('Select a union of groups and keep the original order'));
        self::assertFalse($lexer->suspicious('union /* select only in a comment */ groups'));
        self::assertFalse($lexer->suspicious('hello world'));
    }

    public function test_host_and_parser_metadata_policies_are_enforced(): void
    {
        config(['security.mode' => 'protect', 'security.hosts' => ['trusted.example']]);
        $this->get('https://trusted.example/api/query')->assertOk();
        $this->get('https://untrusted.example/api/query')->assertForbidden();
        config(['security.hosts' => []]);
        $this->call('POST', '/api/query', [], [], [], ['CONTENT_LENGTH' => '3', 'HTTP_TRANSFER_ENCODING' => 'chunked'], 'abc')->assertForbidden();
    }

    public function test_invalid_percent_encoding_and_excessive_json_depth_are_detected(): void
    {
        config(['security.mode' => 'protect', 'security.limits.json_depth' => 4]);
        $this->get('/api/query?q=%zz')->assertForbidden();
        $this->postJson('/api/query', ['a' => ['b' => ['c' => ['d' => ['e' => true]]]]])->assertStatus(429);
    }

    public function test_json_duplicate_keys_are_scoped_and_escape_aware(): void
    {
        $keys = new JsonKeys;
        self::assertTrue($keys->duplicates('{"role":"user","r\\u006fle":"admin"}'));
        self::assertFalse($keys->duplicates('{"first":{"name":"one"},"second":{"name":"two"}}'));
        self::assertFalse($keys->duplicates('{"text":"a quoted \\"word\\" and braces {}", "items":[{"name":"one"},{"name":"two"}]}'));
        config(['security.mode' => 'protect']);
        $this->call('POST', '/api/query', [], [], [], ['CONTENT_TYPE' => 'application/json'], '{"a":1,"a":2}')->assertStatus(429);
    }

    public function test_form_operator_and_parser_normalization_are_visible(): void
    {
        config(['security.incidents.driver' => 'database']);
        $this->post('/api/query', ['filter' => ['$ne' => '']])->assertOk();
        self::assertStringContainsString('input.nosql_operator', DB::table('security_incidents')->value('payload'));
        $this->call('POST', '/api/query', [], [], [], ['CONTENT_TYPE' => 'application/x-www-form-urlencoded'], 'account.name=one&account_name=two')->assertOk();
        self::assertStringContainsString('http.pollution', DB::table('security_incidents')->pluck('payload')->implode("\n"));
    }

    public function test_sensitive_patterns_keep_public_front_controller_and_well_known_paths_working(): void
    {
        config(['security.mode' => 'protect']);
        $this->get('/backups/backup-2026.zip')->assertForbidden();
        $this->get('/_ignition/execute-solution')->assertForbidden();
        $this->get('/source.php')->assertForbidden();
        $this->get('/index.php/api/query')->assertNotFound();
        $this->get('/.well-known/security.txt')->assertNotFound();
    }

    public function test_malformed_paths_cannot_crash_configured_pattern_matching(): void
    {
        config(['security.mode' => 'protect', 'security.policies' => ['/api/*' => ['mode' => 'monitor']], 'security.except' => ['/public/*']]);
        $this->get('/%00.env')->assertForbidden();
        // Symfony rejects malformed UTF-8 before package middleware executes.
        $this->get('/%C0%AE%C0%AE/.env')->assertBadRequest();
        $request = Request::create('/%C0%AE%C0%AE/.env');
        $context = RequestContext::from($request, app(TenantResolver::class), app(Redactor::class));
        self::assertTrue($context->ambiguous);
        $findings = iterator_to_array((new SensitiveResourceDetector)->inspect($context));
        self::assertSame('resource.sensitive', $findings[0]->rule);
        self::assertFalse(PathMatcher::matches('*', "/\0.env"));
    }
}
