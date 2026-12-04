<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Data;

final readonly class Finding implements \JsonSerializable
{
    public string $timestamp;

    public function __construct(public string $rule, public string $category, public int $score, public float $confidence = 1.0, public string $component = 'request', public bool $immediate = false, public array $evidence = [], public string $version = '1')
    {
        if ($score < 0 || $score > 100 || ! is_finite($confidence) || $confidence < 0 || $confidence > 1) {
            throw new \InvalidArgumentException('Invalid finding score or confidence.');
        }
        $this->timestamp = gmdate('c');
    }

    public function jsonSerialize(): array
    {
        return ['rule' => $this->rule, 'category' => $this->category, 'severity' => $this->score >= 75 ? 'critical' : ($this->score >= 50 ? 'high' : ($this->score >= 25 ? 'medium' : 'low')), 'score' => $this->score, 'confidence' => $this->confidence, 'component' => $this->component, 'recommended_action' => $this->immediate ? 'block' : 'monitor', 'timestamp' => $this->timestamp, 'version' => $this->version, 'evidence' => $this->evidence];
    }
}
