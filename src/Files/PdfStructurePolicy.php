<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Files;

/** Conservative static PDF object policy; never renders or executes content. */
final class PdfStructurePolicy
{
    private const ACTIVE = ['/JavaScript', '/JS', '/Launch', '/SubmitForm', '/ImportData', '/GoToR', '/GoToE', '/URI', '/RichMedia', '/EmbeddedFile', '/EmbeddedFiles', '/Collection', '/EF', '/F', '/AF', '/RF', '/FFilter', '/FDecodeParms', '/XFA', '/AcroForm', '/OpenAction', '/A', '/AA', '/Annots', '/Names', '/Alternates', '/OPI', '/PS', '/PostScript', '/3D', '/Sound', '/Movie', '/Rendition', '/Encrypt', '/Action', '/Widget', '/Screen'];

    public function valid(#[\SensitiveParameter] array $document, int $maximumObjects, int $maximumPages, int $maximumDecodedBytes, int $maximumPixels): bool
    {
        if ($maximumObjects < 1 || $maximumObjects > 2000 || $maximumPages < 1 || $maximumPages > 500 || $maximumDecodedBytes < 1 || $maximumDecodedBytes > 524288 || $maximumPixels < 1 || $maximumPixels > 16000000) {
            return false;
        }
        $header = $document['qpdf'][0] ?? null;
        $objects = $document['qpdf'][1] ?? null;
        $pages = $document['pages'] ?? null;
        if (! is_array($header) || ($header['jsonversion'] ?? null) !== 2 || ! in_array($header['pdfversion'] ?? null, ['1.0', '1.1', '1.2', '1.3', '1.4', '1.5', '1.6', '1.7', '2.0'], true) || ! is_int($header['maxobjectid'] ?? null) || $header['maxobjectid'] < 1 || $header['maxobjectid'] > 100000 || ! is_array($objects) || count($objects) < 2 || count($objects) > $maximumObjects || ! is_array($pages) || ! array_is_list($pages) || $pages === [] || count($pages) > $maximumPages) {
            return false;
        }
        $references = [];
        foreach ($objects as $id => $object) {
            if (! is_string($id) || ($id !== 'trailer' && ! preg_match('/^obj:([1-9][0-9]{0,5}) ([0-9]{1,5}) R$/D', $id)) || ! is_array($object) || count($object) !== 1 || (! array_key_exists('value', $object) && ! array_key_exists('stream', $object))) {
                return false;
            }
            if ($id !== 'trailer') {
                $references[substr($id, 4)] = true;
            }
        }
        $root = $objects['trailer']['value']['/Root'] ?? null;
        if (! is_string($root) || ($objects['obj:'.$root]['value']['/Type'] ?? null) !== '/Catalog') {
            return false;
        }
        $pageReferences = [];
        foreach ($pages as $page) {
            $reference = is_array($page) ? ($page['object'] ?? null) : null;
            if (! is_string($reference) || isset($pageReferences[$reference]) || ($objects['obj:'.$reference]['value']['/Type'] ?? null) !== '/Page') {
                return false;
            }
            $pageReferences[$reference] = true;
        }
        $decodedBytes = 0;
        $nodes = 0;
        $stack = [[$objects, 0]];
        while ($stack !== []) {
            [$value, $depth] = array_pop($stack);
            if (++$nodes > 10000 || $depth > 32) {
                return false;
            }
            if (is_array($value)) {
                if (array_key_exists('stream', $value)) {
                    $stream = $value['stream'];
                    if (! is_array($stream) || ! is_array($stream['dict'] ?? null) || ! is_string($stream['data'] ?? null) || array_diff(array_keys($stream), ['dict', 'data']) !== []) {
                        return false;
                    }
                    $data = base64_decode($stream['data'], true);
                    if ($data === false || base64_encode($data) !== $stream['data'] || strlen($data) > $maximumDecodedBytes - $decodedBytes) {
                        return false;
                    }
                    $decodedBytes += strlen($data);
                    $probe = new ContentProbe;
                    $probe->append($data);
                    if ($probe->indicators() !== [] || ContentProbe::executable($data) || ContentProbe::archive($data)) {
                        return false;
                    }
                    $dictionary = $stream['dict'];
                    // Remaining filters were not decoded by generalized mode.
                    // Only directly bounded JPEG image streams are accepted.
                    if (isset($dictionary['/Filter']) && (($dictionary['/Subtype'] ?? null) !== '/Image' || $dictionary['/Filter'] !== '/DCTDecode')) {
                        return false;
                    }
                    if (($dictionary['/Subtype'] ?? null) === '/Image') {
                        $width = $dictionary['/Width'] ?? null;
                        $height = $dictionary['/Height'] ?? null;
                        if (! is_int($width) || ! is_int($height) || $width < 1 || $height < 1 || $width > 16384 || $height > 16384 || $maximumPixels < $width * $height) {
                            return false;
                        }
                    }
                    unset($value['stream']['data']);
                }
                foreach ($value as $key => $child) {
                    if (is_string($key) && ($name = $this->name($key)) !== null && $this->unsafeName($name)) {
                        return false;
                    }
                    $stack[] = [$child, $depth + 1];
                }
            } elseif (is_string($value)) {
                if (strlen($value) > 65536 || (($name = $this->name($value)) !== null && $this->unsafeName($name)) || (preg_match('/^[0-9]+ [0-9]+ R$/D', $value) && ! isset($references[$value]))) {
                    return false;
                }
            } elseif (! is_null($value) && ! is_bool($value) && ! is_int($value) && (! is_float($value) || ! is_finite($value))) {
                return false;
            }
        }

        return true;
    }

    private function name(string $value): ?string
    {
        if (str_starts_with($value, 'n:/')) {
            return preg_replace_callback('/#([0-9a-f]{2})/i', static fn ($match) => chr(hexdec($match[1])), substr($value, 2));
        }

        return str_starts_with($value, '/') ? $value : null;
    }

    private function unsafeName(string $name): bool
    {
        return strlen($name) > 128 || preg_match('~^/[^\x00-\x20\x7f\p{C}]+$~uD', $name) !== 1 || in_array($name, self::ACTIVE, true);
    }
}
