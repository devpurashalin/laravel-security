<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Services;

/** Validate queued/direct adapter input before persistence or event delivery. */
final class IncidentEnvelope
{
    public function __construct(private Redactor $redactor) {}

    public function prepare(#[\SensitiveParameter] array $input): array
    {
        $application = $input['application'] ?? config('security.application');
        foreach (['id', 'identity', 'path_hash', 'action', 'occurred_at'] as $key) {
            if (! isset($input[$key]) || ! is_string($input[$key]) || $input[$key] === '' || strlen($input[$key]) > 256 || preg_match('/[\x00-\x1f\x7f]/', $input[$key])) {
                throw new \InvalidArgumentException('Invalid incident envelope.');
            }
        }
        if (! is_string($application) || $application === '' || strlen($application) > 255 || preg_match('//u', $application) !== 1 || preg_match('/[\x00-\x1f\x7f]/', $application)) {
            throw new \InvalidArgumentException('Invalid incident application.');
        }
        $tenant = $input['tenant'] ?? null;
        if ($tenant !== null && (! is_string($tenant) || $tenant === '' || strlen($tenant) > 255 || preg_match('//u', $tenant) !== 1 || preg_match('/[\x00-\x1f\x7f]/', $tenant))) {
            throw new \InvalidArgumentException('Invalid incident tenant.');
        }
        foreach (['correlation' => 64, 'ip' => 128, 'method' => 32, 'route' => 512] as $field => $maximum) {
            if (isset($input[$field]) && (! is_string($input[$field]) || strlen($input[$field]) > $maximum)) {
                throw new \InvalidArgumentException('Invalid incident metadata.');
            }
        }
        if (! is_int($input['score'] ?? null) || $input['score'] < 0 || $input['score'] > 100 || ! in_array($input['action'], ['allow', 'monitor', 'challenge', 'limit', 'block'], true)) {
            throw new \InvalidArgumentException('Invalid incident decision.');
        }
        if (strlen($input['id']) > 64 || ! preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})$/D', $input['occurred_at'])) {
            throw new \InvalidArgumentException('Invalid incident occurrence.');
        }
        $date = date_parse($input['occurred_at']);
        if ($date['warning_count'] !== 0 || $date['error_count'] !== 0) {
            throw new \InvalidArgumentException('Invalid incident occurrence time.');
        }
        $input['occurred_at'] = (new \DateTimeImmutable($input['occurred_at']))->setTimezone(new \DateTimeZone('UTC'))->format(DATE_ATOM);
        if (! preg_match('/^\d{4}-/D', $input['occurred_at'])) {
            throw new \InvalidArgumentException('Incident occurrence time is outside supported bounds.');
        }
        $rules = $input['rules'] ?? null;
        if (! is_array($rules) || ! array_is_list($rules) || $rules === [] || count($rules) > 64) {
            throw new \InvalidArgumentException('Invalid incident findings.');
        }
        $safeRules = [];
        foreach ($rules as $rule) {
            if (! is_array($rule) || ! is_string($rule['rule'] ?? null) || ! preg_match('/^[A-Za-z0-9_.:-]{1,128}$/D', $rule['rule'])) {
                throw new \InvalidArgumentException('Invalid incident finding.');
            }
            $score = $rule['score'] ?? $input['score'];
            $confidence = $rule['confidence'] ?? 1.0;
            if (! is_int($score) || $score < 0 || $score > 100 || (! is_int($confidence) && ! is_float($confidence)) || ! is_finite((float) $confidence) || $confidence < 0 || $confidence > 1) {
                throw new \InvalidArgumentException('Invalid incident finding decision.');
            }
            $rule['score'] = $score;
            $rule['confidence'] = (float) $confidence;
            $rule['severity'] = $score >= 75 ? 'critical' : ($score >= 50 ? 'high' : ($score >= 25 ? 'medium' : 'low'));
            foreach (['category' => 'unspecified', 'component' => 'request'] as $field => $default) {
                $rule[$field] ??= $default;
                if (! is_string($rule[$field]) || ! preg_match('/^[A-Za-z0-9_.:-]{1,64}$/D', $rule[$field])) {
                    throw new \InvalidArgumentException('Invalid incident finding metadata.');
                }
            }
            // Finding evidence is intentionally excluded, including old queued payloads.
            $safeRules[] = array_intersect_key($rule, array_flip(['rule', 'category', 'severity', 'score', 'confidence', 'component', 'recommended_action', 'timestamp', 'version']));
        }
        $safe = array_intersect_key($input, array_flip(['id', 'correlation', 'identity', 'ip', 'method', 'path_hash', 'route', 'score', 'action', 'occurred_at']));
        $safe['application'] = $application;
        $safe['tenant'] = $tenant;
        $safe = $this->redactor->clean($safe);
        // Optional explanatory graphs cannot consume the finding envelope's budget.
        $safe['rules'] = $this->redactor->clean($safeRules);
        if (isset($input['explanation'])) {
            $safe['explanation'] = $this->redactor->clean($input['explanation']);
        }
        $safe['application_scope'] = IncidentScope::application($application);
        if (strlen(json_encode($safe, JSON_THROW_ON_ERROR)) > 65536) {
            throw new \InvalidArgumentException('Incident exceeds its storage budget.');
        }

        return $safe;
    }
}
