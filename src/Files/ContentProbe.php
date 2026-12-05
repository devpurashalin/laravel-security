<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Files;

/** Bounded indicators; never a claim of malware-free or exploit-free content. */
final class ContentProbe
{
    private string $tail = '';

    private array $indicators = [];

    public function append(#[\SensitiveParameter] string $bytes, bool $pdf = false): void
    {
        $sample = $this->tail.$bytes;
        if (preg_match('/<\?(?:php\b|=)|<%|<script\s{1,32}language\s{0,16}=\s{0,16}["\x27]?php/i', $sample)) {
            $this->indicators['upload.executable_content'] = true;
        }
        if ($pdf) {
            $decoded = preg_replace_callback('/#([a-f0-9]{2})/i', static fn ($match) => chr(hexdec($match[1])), $sample);
            if (preg_match('~/(?:JavaScript|JS|Launch|RichMedia|EmbeddedFile|XFA|OpenAction|AA)(?=[\s/<>\[\](){}%]|$)~', $decoded)) {
                $this->indicators['upload.document_active_content'] = true;
            }
            if (preg_match('~/Encrypt(?=[\s/<>\[\](){}%]|$)~', $decoded)) {
                $this->indicators['upload.document_encrypted'] = true;
            }
        }
        $this->tail = substr($sample, -512);
    }

    public function indicators(): array
    {
        return array_keys($this->indicators);
    }

    public static function executable(#[\SensitiveParameter] string $prefix): bool
    {
        foreach (["\x7fELF", 'MZ', '#!', "\xfe\xed\xfa\xce", "\xce\xfa\xed\xfe", "\xfe\xed\xfa\xcf", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe"] as $magic) {
            if (str_starts_with($prefix, $magic)) {
                return true;
            }
        }

        return false;
    }

    public static function archive(#[\SensitiveParameter] string $prefix): bool
    {
        foreach (["PK\x03\x04", "PK\x05\x06", "PK\x07\x08", "\x1f\x8b", 'BZh', "\xfd7zXZ\0", "7z\xbc\xaf\x27\x1c", 'Rar!', "\x28\xb5\x2f\xfd"] as $magic) {
            if (str_starts_with($prefix, $magic)) {
                return true;
            }
        }

        return false;
    }
}
