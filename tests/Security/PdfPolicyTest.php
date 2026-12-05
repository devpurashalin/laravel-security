<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Files\PdfStructurePolicy;
use PHPUnit\Framework\TestCase;

final class PdfPolicyTest extends TestCase
{
    private function document(): array
    {
        return ['qpdf' => [['jsonversion' => 2, 'pdfversion' => '1.7', 'maxobjectid' => 4],
            ['trailer' => ['value' => ['/Root' => '1 0 R']],
                'obj:1 0 R' => ['value' => ['/Type' => '/Catalog', '/Pages' => '2 0 R']],
                'obj:2 0 R' => ['value' => ['/Type' => '/Pages', '/Kids' => ['3 0 R'], '/Count' => 1]],
                'obj:3 0 R' => ['value' => ['/Type' => '/Page', '/Parent' => '2 0 R', '/Contents' => '4 0 R']],
                'obj:4 0 R' => ['stream' => ['dict' => [], 'data' => base64_encode('controlled static content')]]]],
            'pages' => [['object' => '3 0 R']]];
    }

    private function valid(array $document, int $decoded = 524288): bool
    {
        return (new PdfStructurePolicy)->valid($document, 1000, 100, $decoded, 8000000);
    }

    public function test_static_objects_and_complete_decoded_stream_are_accepted(): void
    {
        self::assertTrue($this->valid($this->document()));
    }

    public function test_active_names_and_keys_in_any_object_are_rejected_including_encoded_names(): void
    {
        foreach (['/JS', '/JavaScript', '/OpenAction', '/AA', '/Annots', '/URI', '/XFA', '/EmbeddedFiles', '/Encrypt', '/Launch', 'n:/Java#53cript', 'n:/JavaScript#00', "/JavaScript\u{202e}"] as $name) {
            $document = $this->document();
            $document['qpdf'][1]['obj:2 0 R']['value'][$name] = 'u:private content';
            self::assertFalse($this->valid($document));
            $document = $this->document();
            $document['qpdf'][1]['obj:4 0 R']['stream']['dict']['/S'] = $name;
            self::assertFalse($this->valid($document));
        }
    }

    public function test_dangling_references_duplicate_pages_and_invalid_headers_are_rejected(): void
    {
        $document = $this->document();
        $document['qpdf'][1]['obj:3 0 R']['value']['/Contents'] = '999 0 R';
        self::assertFalse($this->valid($document));
        $document = $this->document();
        $document['pages'][] = $document['pages'][0];
        self::assertFalse($this->valid($document));
        foreach ([['jsonversion', 1], ['pdfversion', '99.0'], ['maxobjectid', PHP_INT_MAX]] as [$field, $value]) {
            $document = $this->document();
            $document['qpdf'][0][$field] = $value;
            self::assertFalse($this->valid($document));
        }
    }

    public function test_complete_decompressed_byte_budget_and_executable_or_archive_streams_are_enforced(): void
    {
        self::assertFalse($this->valid($this->document(), 1));
        foreach (['<?php controlled fixture', "\x7fELFcontrolled", "PK\x03\x04owned"] as $bytes) {
            $document = $this->document();
            $document['qpdf'][1]['obj:4 0 R']['stream']['data'] = base64_encode($bytes);
            self::assertFalse($this->valid($document));
        }
        $document = $this->document();
        $document['qpdf'][1]['obj:4 0 R']['stream']['data'] = 'invalid base64';
        self::assertFalse($this->valid($document));
    }

    public function test_opaque_filters_and_excessive_image_dimensions_are_not_approved(): void
    {
        $document = $this->document();
        $document['qpdf'][1]['obj:4 0 R']['stream']['dict']['/Filter'] = '/UnknownFilter';
        self::assertFalse($this->valid($document));
        $document['qpdf'][1]['obj:4 0 R']['stream']['dict'] = ['/Subtype' => '/Image', '/Filter' => '/DCTDecode', '/Width' => 1000000, '/Height' => 1000000];
        self::assertFalse($this->valid($document));
    }
}
