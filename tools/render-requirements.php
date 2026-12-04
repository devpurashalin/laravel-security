<?php

$data = json_decode(file_get_contents(__DIR__.'/../docs/final-requirements.json'), true, 512, JSON_THROW_ON_ERROR);
$statuses = ['Implemented and remotely verified', 'Implemented and locally verified', 'Implemented but externally unverified', 'Partially implemented', 'Not implemented', 'Requires infrastructure configuration', 'Requires third-party credentials', 'Requires independent security certification'];
$counts = array_fill_keys($statuses, 0);
$out = "# Final requirement register\n\nAccepted baseline: `{$data['baseline']}`. Each unique requirement retains original/final brief source references. Identical requirements share an ID. Evidence is required for closure; class existence is insufficient. This register is maintained throughout implementation. Source hashes and machine-readable rows are in [final-requirements.json](final-requirements.json).\n\n";
foreach ($data['requirements'] as $row) {
    if (! array_key_exists($row['status'], $counts)) {
        throw new RuntimeException('Invalid requirement status');
    }
    $counts[$row['status']]++;
}
$out .= "| Status | Count |\n|---|---:|\n";
foreach ($counts as $status => $count) {
    $out .= "| $status | $count |\n";
}
$out .= "\n## Traceability\n\n| ID | Requirement | Status | Implementation | Tests / verification | Limitations |\n|---|---|---|---|---|---|\n";
$escape = fn (string $s) => str_replace(["\n", '|'], [' ', '\\|'], $s);
foreach ($data['requirements'] as $row) {
    $out .= '| '.$row['id'].' | '.$escape($row['requirement']).'<br><small>'.$escape(implode('; ', $row['sources'])).'</small> | '.$row['status'].' | '.$escape(implode(', ', $row['implementation'])).' | '.$escape(implode(', ', array_merge($row['tests'], $row['verification']))).' | '.$escape($row['limitations'])." |\n";
}
file_put_contents(__DIR__.'/../docs/FINAL_REQUIREMENT_REGISTER.md', $out);
echo count($data['requirements']).' requirements; '.json_encode($counts)."\n";
