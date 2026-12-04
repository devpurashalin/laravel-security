<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Support;

final class SqlIndicators
{
    /** Bounded lexical indicators, never SQL execution or an exploit verdict. */
    public function suspicious(string $input): bool
    {
        if (! preg_match('/\b(?:union|select|or|and|sleep|benchmark)\b/i', $input)) {
            return false;
        }
        $tokens = [];
        $length = min(strlen($input), 36864);
        $position = 0;
        while ($position < $length && count($tokens) < 512) {
            $char = $input[$position];
            if (ctype_space($char)) {
                $position++;

                continue;
            }
            if (substr($input, $position, 2) === '/*') {
                $end = strpos($input, '*/', $position + 2);
                if ($end === false) {
                    break;
                }
                $position = $end + 2;

                continue;
            }
            if (substr($input, $position, 2) === '--' || $char === '#') {
                $end = strpos($input, "\n", $position + 1);
                $position = $end === false ? $length : $end + 1;

                continue;
            }
            if ($char === "'" || $char === '"') {
                $quote = $char;
                $position++;
                $value = '';
                while ($position < $length) {
                    $next = $input[$position++];
                    if ($next === '\\' && $position < $length) {
                        $value .= $input[$position++];

                        continue;
                    }
                    if ($next === $quote) {
                        if ($position < $length && $input[$position] === $quote) {
                            $value .= $quote;
                            $position++;

                            continue;
                        }
                        break;
                    }
                    if (strlen($value) < 64) {
                        $value .= $next;
                    }
                }
                $tokens[] = ['literal', $value];

                continue;
            }
            if (ctype_alnum($char) || $char === '_') {
                $start = $position++;
                while ($position < $length && (ctype_alnum($input[$position]) || $input[$position] === '_')) {
                    $position++;
                }
                $word = strtolower(substr($input, $start, min(64, $position - $start)));
                $tokens[] = [ctype_digit($word) ? 'literal' : 'word', $word];

                continue;
            }
            $tokens[] = ['operator', $char];
            $position++;
        }
        foreach ($tokens as $i => $token) {
            if ($token === ['word', 'union'] && in_array($tokens[$i + 1] ?? [], [['word', 'select'], ['word', 'all']], true)) {
                if (($tokens[$i + 1][1] === 'select') || ($tokens[$i + 2] ?? null) === ['word', 'select']) {
                    return true;
                }
            }
            if (in_array($token, [['word', 'sleep'], ['word', 'benchmark']], true) && ($tokens[$i + 1] ?? null) === ['operator', '(']) {
                return true;
            }
            if (in_array($token, [['word', 'or'], ['word', 'and']], true) && ($tokens[$i + 1][0] ?? null) === 'literal' && ($tokens[$i + 2] ?? null) === ['operator', '='] && ($tokens[$i + 3][0] ?? null) === 'literal' && $tokens[$i + 1][1] === $tokens[$i + 3][1]) {
                return true;
            }
        }

        return false;
    }
}
