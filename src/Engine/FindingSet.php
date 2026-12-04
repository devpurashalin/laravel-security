<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Engine;

final class FindingSet
{
    public function strongest(array $findings): array
    {
        $confidence = config('security.scoring.immediate_confidence', .9);
        if (! is_numeric($confidence) || $confidence < .9 || $confidence > 1) {
            throw new \InvalidArgumentException('Invalid immediate confidence threshold.');
        }
        $unique = [];
        foreach ($findings as $finding) {
            $key = json_encode([$finding->rule, $finding->component], JSON_THROW_ON_ERROR);
            $existing = $unique[$key] ?? null;
            if ($existing === null || [$finding->immediate && $finding->confidence >= $confidence, $finding->score * $finding->confidence] > [$existing->immediate && $existing->confidence >= $confidence, $existing->score * $existing->confidence]) {
                $unique[$key] = $finding;
            }
        }

        return array_values($unique);
    }
}
