<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Tests\TestCase;

final class RedactionBoundaryTest extends TestCase
{
    public function test_mandatory_sensitive_fields_survive_disabled_optional_redaction(): void
    {
        config(['security.privacy.redact' => []]);
        $redactor = app(Redactor::class);
        foreach (['password', 'one_time_password', 'OTP', 'sessionSecret', 'api-key', 'APP_KEY', 'credentials', 'authorization', "pass\u{200b}word", 'raw_request', 'response_body', 'private_key', 'card_number'] as $key) {
            self::assertSame(['[redacted]'], array_values($redactor->clean([$key => 'controlled-private-value'])));
        }
    }

    public function test_free_form_credentials_and_headers_are_scrubbed_before_truncation(): void
    {
        $redactor = app(Redactor::class);
        foreach ([
            'password="controlled private value"',
            "DB_PASSWORD='controlled private value'",
            '{"apiKey":"controlled-private-value","ok":true}',
            'Authorization: Digest controlled-private-value',
            'Bearer controlled-private-value',
            'Basic Y29udHJvbGxlZDpwYXNzd29yZA==',
            'prefix APP_KEY='.str_repeat('S', 5000),
            json_encode(['password' => 'controlled"private-value', 'ok' => true], JSON_THROW_ON_ERROR),
            'password="controlled-private-value',
        ] as $value) {
            $result = $redactor->clean($value);
            self::assertStringNotContainsString('controlled', $result);
            self::assertStringNotContainsString('private-value', $result);
            self::assertStringNotContainsString('Y29udHJvbGxlZA', $result);
            self::assertStringNotContainsString(str_repeat('S', 20), $result);
            self::assertLessThanOrEqual(512, strlen($result));
        }
    }

    public function test_private_keys_are_removed_even_when_the_end_marker_is_outside_the_budget(): void
    {
        $redactor = app(Redactor::class);
        foreach (['RSA PRIVATE KEY', 'PRIVATE KEY', 'OPENSSH PRIVATE KEY', 'PGP PRIVATE KEY BLOCK'] as $label) {
            $result = $redactor->clean('prefix -----BEGIN '.$label."-----\n".str_repeat('controlled-private-key', 1000));
            self::assertStringNotContainsString('controlled-private-key', $result);
            self::assertStringNotContainsString('BEGIN', $result);
            self::assertStringContainsString('[redacted private key]', $result);
        }
    }

    public function test_recognized_tokens_and_payment_numbers_are_removed_without_changing_ordinary_scores(): void
    {
        $redactor = app(Redactor::class);
        $jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturecontrolled123';
        foreach ([$jwt, 'AKIAABCDEFGHIJKLMNOP', 'ghp_'.str_repeat('a', 30), 'sk_live_'.str_repeat('a', 30), '4111 1111 1111 1111', '4111111111111111'] as $value) {
            self::assertStringNotContainsString($value, $redactor->clean($value));
        }
        self::assertSame('[redacted]', $redactor->clean(4111111111111111));
        self::assertSame(['score' => 90, 'confidence' => .9, 'valid' => true, 'empty' => null], $redactor->clean(['score' => 90, 'confidence' => .9, 'valid' => true, 'empty' => null]));
    }

    public function test_invalid_utf8_and_multibyte_truncation_always_produce_serializable_metadata(): void
    {
        $result = app(Redactor::class)->clean(['message' => str_repeat('€', 200), 'invalid' => "owned\xff\xfe", 'not_finite' => INF]);
        self::assertSame(1, preg_match('//u', $result['message']));
        self::assertLessThanOrEqual(512, strlen($result['message']));
        self::assertSame('[non-finite]', $result['not_finite']);
        self::assertIsString(json_encode($result, JSON_THROW_ON_ERROR));
    }

    public function test_field_names_cannot_leak_credentials_or_overwrite_an_existing_normalized_key(): void
    {
        $result = app(Redactor::class)->clean(['password=controlled-private-value' => 'private', 'ab' => 'first', "a\nb" => 'second', str_repeat('x', 101) => 'untrusted']);
        self::assertStringNotContainsString('controlled-private-value', json_encode($result, JSON_THROW_ON_ERROR));
        self::assertSame('first', $result['ab']);
        self::assertCount(4, $result);
        self::assertContains('[redacted]', $result);
    }

    public function test_broad_self_referencing_metadata_is_bounded_and_keeps_simple_envelope_fields(): void
    {
        $graph = [];
        for ($index = 0; $index < 100; $index++) {
            $graph['branch'.$index] = &$graph;
        }
        $started = hrtime(true);
        $result = app(Redactor::class)->clean(['explanation' => &$graph, 'score' => 90, 'occurred_at' => '2026-12-05T00:00:00Z']);
        self::assertSame(90, $result['score']);
        self::assertSame('2026-12-05T00:00:00Z', $result['occurred_at']);
        self::assertLessThan(2, (hrtime(true) - $started) / 1e9);
        self::assertLessThan(1048576, strlen(json_encode($result, JSON_THROW_ON_ERROR)));
    }

    public function test_hmac_rejects_non_string_keys_instead_of_collapsing_them_to_a_shared_literal(): void
    {
        config(['security.privacy.key' => ['invalid']]);
        $this->expectException(\RuntimeException::class);
        app(Redactor::class)->fingerprint('controlled');
    }

    public function test_unknown_objects_are_never_executed_or_serialized(): void
    {
        $object = new class
        {
            public function __toString(): string
            {
                throw new \LogicException('Untrusted conversion executed.');
            }
        };
        self::assertSame('[object]', app(Redactor::class)->clean($object));
    }

    public function test_custom_sensitive_words_apply_to_annotations_and_invalid_policies_fail_closed(): void
    {
        config(['security.privacy.redact' => ['bank_account']]);
        self::assertStringNotContainsString('controlled-private-value', app(Redactor::class)->text('bank_account="controlled-private-value"'));
        config(['security.privacy.redact' => ['___']]);
        $this->expectException(\InvalidArgumentException::class);
        app(Redactor::class)->clean(['safe' => true]);
    }

    public function test_unicode_format_controls_cannot_obfuscate_credential_labels_or_log_lines(): void
    {
        $result = app(Redactor::class)->clean("pass\u{200b}word=controlled-private-value\u{2028}safe=true\u{202e}");
        self::assertStringNotContainsString('controlled-private-value', $result);
        self::assertSame(0, preg_match('/\p{Cf}|\p{Zl}|\p{Zp}/u', $result));
    }
}
