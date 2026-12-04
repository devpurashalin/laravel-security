<?php

$xml = simplexml_load_file($argv[1] ?? 'coverage/clover.xml');
if ($xml === false) {
    throw new RuntimeException('Coverage report unreadable.');
}
$metrics = $xml->project->metrics;
$total = (int) $metrics['statements'];
$covered = (int) $metrics['coveredstatements'];
if ($total === 0) {
    throw new RuntimeException('No statement coverage measured.');
}
$percent = 100 * $covered / $total;
printf("Line coverage: %.2f%% (%d/%d)\n", $percent, $covered, $total);
exit($percent >= (float) ($argv[2] ?? 90) ? 0 : 1);
