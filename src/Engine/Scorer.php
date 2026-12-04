<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Engine;

use DevpuraShalin\Security\Contracts\ContextualDecisionPolicy;
use DevpuraShalin\Security\Data\Decision;
use DevpuraShalin\Security\Data\RequestContext;

final class Scorer implements ContextualDecisionPolicy
{
    public function decide(array $findings, string $mode): Decision
    {
        return $this->score($findings, $mode, []);
    }

    public function decideFor(RequestContext $context, array $findings, string $mode, array $settings): Decision
    {
        return $this->score($findings, $mode, $settings);
    }

    private function score(array $findings, string $mode, array $settings): Decision
    {
        if (! in_array($mode, ['disabled', 'monitor', 'protect', 'strict'], true)) {
            throw new \InvalidArgumentException('Invalid decision mode.');
        }
        $thresholds = array_replace(config('security.thresholds'), $settings['thresholds'] ?? []);
        foreach ($thresholds as $threshold) {
            if (! is_numeric($threshold) || $threshold < 0 || $threshold > 100) {
                throw new \InvalidArgumentException('Invalid score threshold.');
            }
        }
        $confidence = config('security.scoring.immediate_confidence', .9);
        if (! is_numeric($confidence) || $confidence < .9 || $confidence > 1) {
            throw new \InvalidArgumentException('Invalid immediate confidence threshold.');
        }
        $unique = (new FindingSet)->strongest($findings);
        $score = 0;
        $observedScore = 0;
        $immediate = false;
        $contributions = [];
        foreach ($unique as $finding) {
            $rule = (config('security.scoring.rules', [])[$finding->rule] ?? []);
            $weight = $rule['weight'] ?? (config('security.weights')[$finding->rule] ?? 1);
            if (! is_numeric($weight) || ! is_finite((float) $weight) || $weight < 0 || $weight > 10) {
                throw new \InvalidArgumentException('Invalid rule weight.');
            }
            $mandatory = $finding->immediate && $finding->confidence >= $confidence;
            $ruleMode = $rule['mode'] ?? $mode;
            if (! in_array($ruleMode, ['disabled', 'monitor', 'protect', 'strict'], true)) {
                throw new \InvalidArgumentException('Invalid rule mode.');
            }
            // Monitor-only rule contributions remain visible, but cannot cause enforcement.
            $points = (int) round($finding->score * $finding->confidence * $weight);
            $observedScore += $points;
            $enforcing = $mandatory || in_array($ruleMode, ['protect', 'strict'], true);
            $contributions[] = ['rule' => $finding->rule, 'component' => $finding->component, 'points' => $points, 'confidence' => $finding->confidence, 'mode' => $ruleMode, 'immediate' => $mandatory];
            if ($enforcing || ! in_array($mode, ['protect', 'strict'], true)) {
                $score += $points;
            }
            $immediate = $immediate || $mandatory;
        }
        $score = max(0, min(100, $score));
        $action = $mode !== 'disabled' && $observedScore >= $thresholds['monitor'] ? 'monitor' : 'allow';
        if (in_array($mode, ['protect', 'strict'], true)) {
            if ($score >= $thresholds['limit']) {
                $action = 'limit';
            }
            if ($immediate || $score >= $thresholds['block']) {
                $action = 'block';
            }
        }

        if ($action === 'block' && ! $immediate && $unique !== [] && count(array_filter($unique, fn ($finding) => in_array($finding->category, ['rate_limit', 'rate_capacity'], true))) === count($unique)) {
            $action = 'limit';
        }

        return new Decision($score, $action, array_values($unique), max(1, min(86400, (int) ($settings['_rate_retry_after'] ?? 60))), ['mode' => $mode, 'observed_score' => min(100, $observedScore), 'thresholds' => $thresholds, 'immediate' => $immediate, 'contributions' => $contributions]);
    }
}
