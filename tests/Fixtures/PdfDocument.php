<?php

namespace DevpuraShalin\Security\Tests\Fixtures;

/** Generated owned syntax fixtures; no downloaded customer documents. */
final class PdfDocument
{
    public static function bytes(string $catalog = '', string $content = '', array $extraObjects = []): string
    {
        $objects = ['<< /Type /Catalog /Pages 2 0 R '.$catalog.' >>',
            '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
            '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Resources <<>> /Contents 4 0 R >>',
            '<< /Length '.strlen($content).' >>'."\nstream\n".$content."\nendstream", ...$extraObjects];
        $bytes = "%PDF-1.7\n%\xe2\xe3\xcf\xd3\n";
        $offsets = [0];
        foreach ($objects as $index => $object) {
            $offsets[] = strlen($bytes);
            $bytes .= ($index + 1)." 0 obj\n".$object."\nendobj\n";
        }
        $xref = strlen($bytes);
        $bytes .= 'xref'."\n0 ".count($offsets)."\n0000000000 65535 f \n";
        foreach (array_slice($offsets, 1) as $offset) {
            $bytes .= sprintf("%010d 00000 n \n", $offset);
        }

        return $bytes.'trailer'."\n<< /Size ".count($offsets).' /Root 1 0 R >>'."\nstartxref\n".$xref."\n%%EOF\n";
    }
}
