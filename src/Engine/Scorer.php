<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Engine;

use DevpuraShalin\Security\Contracts\DecisionPolicy;
use DevpuraShalin\Security\Data\Decision;

final class Scorer implements DecisionPolicy
{
    public function decide(array $findings, string $mode): Decision
    {
        $score = 0;
        $immediate = false;
        $unique = [];
        foreach ($findings as $f) {
            $unique[$f->rule.'|'.$f->component] = $f;
        }
        foreach ($unique as $f) {
            $score += (int) round($f->score * $f->confidence * (config('security.weights')[$f->rule] ?? 1));
            $immediate = $immediate || $f->immediate;
        }
        $score = max(0, min(100, $score));
        $action = 'allow';
        if ($score >= config('security.thresholds.monitor')) {
            $action = 'monitor';
        }
        if (in_array($mode, ['protect', 'strict'])) {
            if ($score >= config('security.thresholds.limit')) {
                $action = 'limit';
            }
            if ($immediate || $score >= config('security.thresholds.block')) {
                $action = 'block';
            }
        }

        return new Decision($score, $action, array_values($unique));
    }
}
