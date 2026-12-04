<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Support;

final class JsonKeys
{
    /** Call only on successfully decoded, bounded JSON. No values are retained. */
    public function duplicates(string $json): bool
    {
        $stack = [];
        $length = strlen($json);
        for ($i = 0; $i < $length; $i++) {
            $char = $json[$i];
            if ($char === '{' || $char === '[') {
                $stack[] = ['object' => $char === '{', 'keys' => []];

                continue;
            }
            if ($char === '}' || $char === ']') {
                array_pop($stack);

                continue;
            }
            if ($char !== '"') {
                continue;
            }
            $start = $i++;
            while ($i < $length) {
                if ($json[$i] === '\\') {
                    $i += 2;

                    continue;
                }
                if ($json[$i] === '"') {
                    break;
                }
                $i++;
            }
            $next = $i + 1;
            while ($next < $length && ctype_space($json[$next])) {
                $next++;
            }
            $index = count($stack) - 1;
            if ($next < $length && $json[$next] === ':' && $index >= 0 && $stack[$index]['object']) {
                $key = json_decode(substr($json, $start, $i - $start + 1), true, 4, JSON_THROW_ON_ERROR);
                if (isset($stack[$index]['keys'][$key])) {
                    return true;
                }
                $stack[$index]['keys'][$key] = true;
            }
        }

        return false;
    }
}
