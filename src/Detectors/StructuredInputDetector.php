<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Detectors;

use DevpuraShalin\Security\Contracts\Detector;
use DevpuraShalin\Security\Data\Finding;
use DevpuraShalin\Security\Data\RequestContext;

final class StructuredInputDetector implements Detector
{
    private const OPERATORS = ['$where', '$ne', '$gt', '$gte', '$lt', '$lte', '$regex', '$expr', '$function', '$accumulator', '$or', '$nor'];

    public function inspect(RequestContext $context): iterable
    {
        $data = [$context->request->query->all(), $context->request->request->all()];
        $json = json_decode($context->body, true, (int) config('security.limits.json_depth'));
        if (is_array($json)) {
            $data[] = $json;
        }
        $remaining = 500;
        $operator = false;
        $remoteFile = false;
        $walk = function (array $values, int $depth) use (&$walk, &$remaining, &$operator, &$remoteFile): void {
            if ($depth > 16) {
                return;
            }
            foreach ($values as $key => $value) {
                if (--$remaining < 0) {
                    return;
                }
                if (is_string($key) && in_array(strtolower($key), self::OPERATORS, true)) {
                    $operator = true;
                }
                if (is_string($key) && in_array(strtolower($key), ['file', 'include', 'template', 'page', 'path'], true) && is_string($value) && preg_match('~^(?:https?|ftp)://~i', substr($value, 0, 512))) {
                    $remoteFile = true;
                }
                if (is_array($value)) {
                    $walk($value, $depth + 1);
                }
            }
        };
        $walk($data, 0);
        if ($operator) {
            yield new Finding('input.nosql_operator', 'nosql_injection', 60, .8, 'structure', false, [], '2');
        }
        if ($remoteFile) {
            yield new Finding('input.remote_inclusion', 'remote_file_inclusion', 60, .7, 'structure', false, [], '2');
        }
        $text = substr($context->body.' '.urldecode($context->sample), 0, (int) config('security.limits.inspect_bytes'));
        $upper = strtoupper($text);
        if (str_contains($upper, '<!DOCTYPE') && (str_contains($upper, '<!ENTITY') || str_contains($upper, ' SYSTEM ') || str_contains($upper, ' PUBLIC '))) {
            yield new Finding('input.xml_entities', 'xml_external_entity', 70, .9, 'body', false, [], '2');
        }
        if (str_contains($text, ')(') && (str_contains($text, '(|') || str_contains($text, '(&') || str_contains($text, '(!')) && (str_contains($text, '*') || str_contains($text, '\00'))) {
            yield new Finding('input.ldap', 'ldap_injection', 60, .75, 'input', false, [], '2');
        }
        if (str_contains($text, '{{') && preg_match('/__(?:class|globals|mro|subclasses)__|\bconstructor\b/i', $text)) {
            yield new Finding('input.template_object', 'template_injection', 70, .85, 'input', false, [], '2');
        }
        if (str_contains($text, '<?php')) {
            $tokens = token_get_all($text);
            foreach (array_slice($tokens, 0, 1000) as $token) {
                if (! is_array($token)) {
                    continue;
                }
                if (in_array($token[0], [T_EVAL, T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE], true) || $token[0] === T_STRING && in_array(strtolower($token[1]), ['system', 'exec', 'shell_exec', 'passthru', 'proc_open'], true)) {
                    yield new Finding('input.php_code', 'code_injection', 80, .8, 'body', false, [], '2');
                    break;
                }
            }
        }
    }
}
