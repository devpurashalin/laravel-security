<?php

namespace DevpuraShalin\Security\Tests\Security;

use DevpuraShalin\Security\Files\PrivateQuarantineDisk;
use DevpuraShalin\Security\Tests\TestCase;

final class QuarantineDiskTest extends TestCase
{
    private string $root;

    private array $streams = [];

    private string $traceArguments;

    protected function setUp(): void
    {
        parent::setUp();
        $this->traceArguments = (string) ini_get('zend.exception_ignore_args');
        ini_set('zend.exception_ignore_args', '0');
        $this->root = realpath(sys_get_temp_dir()).'/shield-owned-quarantine-'.bin2hex(random_bytes(8));
    }

    protected function tearDown(): void
    {
        try {
            foreach ($this->streams as $stream) {
                if (is_resource($stream)) {
                    fclose($stream);
                }
            }
            if (isset($this->root) && is_dir($this->root)) {
                self::assertTrue(app('files')->deleteDirectory($this->root));
            }
        } finally {
            ini_set('zend.exception_ignore_args', $this->traceArguments);
            parent::tearDown();
        }
    }

    private function stream(string $bytes): mixed
    {
        $stream = fopen('php://temp', 'w+b');
        fwrite($stream, $bytes);
        rewind($stream);
        $this->streams[] = $stream;

        return $stream;
    }

    public function test_real_authenticated_streaming_storage_is_private_and_round_trips_multiple_chunks(): void
    {
        $disk = new PrivateQuarantineDisk($this->root);
        $scope = str_repeat('a', 64);
        $id = bin2hex(random_bytes(16));
        $key = random_bytes(32);
        $bytes = 'controlled-sensitive-upload:'.str_repeat('owned content ', 10000);
        $stored = $disk->write($scope, $id, $this->stream($bytes), $key, 'application:tenant:file', strlen($bytes), hrtime(true) / 1e9 + 5);
        $path = $this->root.'/'.$scope.'/'.$id.'.qsf';
        self::assertSame(hash('sha256', $bytes), $stored['digest']);
        self::assertSame($disk->storedSize(strlen($bytes)), filesize($path));
        self::assertSame($stored['stored_bytes'], filesize($path));
        self::assertStringNotContainsString('controlled-sensitive-upload', file_get_contents($path));
        self::assertSame(0700, fileperms($this->root) & 0777);
        self::assertSame(0600, fileperms($path) & 0777);
        $plain = $disk->decrypt($scope, $id, $key, 'application:tenant:file', strlen($bytes), hrtime(true) / 1e9 + 5);
        $this->streams[] = $plain['stream'];
        self::assertSame($bytes, stream_get_contents($plain['stream']));
        self::assertSame(hash('sha256', $bytes), $plain['digest']);
        self::assertFalse($disk->remove($scope, $id), 'An active plaintext reader must prevent cleanup.');
        $disk->closeWorking($scope, $id, $plain['stream']);
        self::assertFileDoesNotExist($plain['path']);
        self::assertTrue($disk->remove($scope, $id));
        self::assertFileDoesNotExist($path);
    }

    public function test_empty_file_and_exact_chunk_boundary_have_authenticated_final_records(): void
    {
        $disk = new PrivateQuarantineDisk($this->root);
        foreach (['', str_repeat('B', 65536)] as $bytes) {
            $scope = str_repeat('b', 64);
            $id = bin2hex(random_bytes(16));
            $key = random_bytes(32);
            $disk->write($scope, $id, $this->stream($bytes), $key, 'owned fixture', strlen($bytes), hrtime(true) / 1e9 + 5);
            $plain = $disk->decrypt($scope, $id, $key, 'owned fixture', strlen($bytes), hrtime(true) / 1e9 + 5);
            $this->streams[] = $plain['stream'];
            self::assertSame($bytes, stream_get_contents($plain['stream']));
            $disk->closeWorking($scope, $id, $plain['stream']);
            self::assertTrue($disk->remove($scope, $id));
        }
    }

    public function test_ciphertext_tampering_and_foreign_tenant_context_never_release_plaintext(): void
    {
        $disk = new PrivateQuarantineDisk($this->root);
        $scope = str_repeat('c', 64);
        $key = str_repeat('K', 32);
        $bytes = 'controlled-private-body';
        foreach (['tampered', 'foreign-context', 'wrong-key', 'truncated', 'trailing-data'] as $case) {
            $id = bin2hex(random_bytes(16));
            $disk->write($scope, $id, $this->stream($bytes), $key, 'tenant-one', strlen($bytes), hrtime(true) / 1e9 + 5);
            $path = $this->root.'/'.$scope.'/'.$id.'.qsf';
            $ciphertext = file_get_contents($path);
            if ($case === 'tampered') {
                $ciphertext[strlen($ciphertext) - 1] = chr(ord($ciphertext[strlen($ciphertext) - 1]) ^ 1);
            } elseif ($case === 'truncated') {
                $ciphertext = substr($ciphertext, 0, -1);
            } elseif ($case === 'trailing-data') {
                $ciphertext .= 'extra';
            }
            file_put_contents($path, $ciphertext);
            try {
                $disk->decrypt($scope, $id, $case === 'wrong-key' ? str_repeat('Z', 32) : $key, $case === 'foreign-context' ? 'tenant-two' : 'tenant-one', strlen($bytes), hrtime(true) / 1e9 + 5);
                self::fail('An unauthenticated quarantine object was released.');
            } catch (\RuntimeException $error) {
                self::assertNull($error->getPrevious());
                self::assertStringNotContainsString($key, print_r($error->getTrace(), true));
                self::assertStringNotContainsString($bytes, (string) $error);
                self::assertFileDoesNotExist($this->root.'/'.$scope.'/'.$id.'.working');
            }
            self::assertTrue($disk->remove($scope, $id));
        }
    }

    public function test_second_reader_cannot_create_unbounded_plaintext_copies_of_one_record(): void
    {
        $disk = new PrivateQuarantineDisk($this->root);
        $scope = str_repeat('d', 64);
        $id = bin2hex(random_bytes(16));
        $key = random_bytes(32);
        $disk->write($scope, $id, $this->stream('owned'), $key, 'context', 5, hrtime(true) / 1e9 + 5);
        $first = $disk->decrypt($scope, $id, $key, 'context', 5, hrtime(true) / 1e9 + 5);
        $this->streams[] = $first['stream'];
        try {
            $disk->decrypt($scope, $id, $key, 'context', 5, hrtime(true) / 1e9 + 5);
            self::fail('A second working copy was created.');
        } catch (\RuntimeException) {
            self::assertSame('owned', stream_get_contents($first['stream']));
            self::assertCount(1, glob($this->root.'/'.$scope.'/*.working'));
        }
        $disk->closeWorking($scope, $id, $first['stream']);
        self::assertTrue($disk->remove($scope, $id));
    }

    public function test_abandoned_workspace_is_cleaned_but_active_reader_and_foreign_descriptor_are_preserved(): void
    {
        $disk = new PrivateQuarantineDisk($this->root);
        $scope = str_repeat('f', 64);
        $id = bin2hex(random_bytes(16));
        $key = random_bytes(32);
        $disk->write($scope, $id, $this->stream('owned'), $key, 'context', 5, hrtime(true) / 1e9 + 5);
        $plain = $disk->decrypt($scope, $id, $key, 'context', 5, hrtime(true) / 1e9 + 5);
        self::assertFalse($disk->cleanWorking($scope, $id));
        try {
            $disk->closeWorking($scope, $id, $this->stream('foreign'));
            self::fail('An unrelated descriptor removed an active private copy.');
        } catch (\RuntimeException) {
            self::assertSame('owned', stream_get_contents($plain['stream']));
        }
        fclose($plain['stream']); // Models process death releasing its OS lock.
        self::assertTrue($disk->cleanWorking($scope, $id));
        self::assertFileDoesNotExist($plain['path']);
        self::assertTrue($disk->remove($scope, $id));
    }

    public function test_malformed_cipher_framing_and_expired_io_never_leave_plaintext(): void
    {
        $disk = new PrivateQuarantineDisk($this->root);
        $scope = str_repeat('f', 64);
        $key = random_bytes(32);
        foreach (['header', 'chunk', 'deadline'] as $failure) {
            $id = bin2hex(random_bytes(16));
            $disk->write($scope, $id, $this->stream('owned'), $key, 'context', 5, hrtime(true) / 1e9 + 5);
            $path = $this->root.'/'.$scope.'/'.$id.'.qsf';
            $bytes = file_get_contents($path);
            if ($failure === 'header') {
                $bytes[0] = 'X';
            } elseif ($failure === 'chunk') {
                $bytes = substr_replace($bytes, pack('N', 65554), 32, 4);
            }
            file_put_contents($path, $bytes);
            try {
                $disk->decrypt($scope, $id, $key, 'context', 5, $failure === 'deadline' ? 0 : hrtime(true) / 1e9 + 5);
                self::fail('Invalid framing or expired I/O exposed private bytes.');
            } catch (\RuntimeException) {
                self::assertFileDoesNotExist($this->root.'/'.$scope.'/'.$id.'.working');
            }
            self::assertTrue($disk->remove($scope, $id));
        }
        foreach (['short', 'long'] as $failure) {
            $id = bin2hex(random_bytes(16));
            try {
                $disk->write($scope, $id, $this->stream('owned'), $key, 'context', $failure === 'short' ? 6 : 4, hrtime(true) / 1e9 + 5);
                self::fail('Changed input length was accepted.');
            } catch (\RuntimeException) {
                self::assertTrue($disk->remove($scope, $id));
            }
        }
    }

    public function test_known_public_directories_and_permissive_private_roots_are_refused(): void
    {
        try {
            new PrivateQuarantineDisk(public_path('shield-never-created'));
            self::fail('Public quarantine storage was accepted.');
        } catch (\RuntimeException) {
            self::assertDirectoryDoesNotExist(public_path('shield-never-created'));
        }
        new PrivateQuarantineDisk($this->root);
        chmod($this->root, 0755);
        $this->expectException(\RuntimeException::class);
        new PrivateQuarantineDisk($this->root);
    }

    public function test_symbolic_links_and_path_traversal_cannot_access_unowned_files(): void
    {
        $disk = new PrivateQuarantineDisk($this->root);
        $scope = str_repeat('e', 64);
        $id = bin2hex(random_bytes(16));
        mkdir($this->root.'/'.$scope, 0700);
        $target = $this->root.'/untouched';
        file_put_contents($target, 'owned untouched fixture');
        symlink($target, $this->root.'/'.$scope.'/'.$id.'.qsf');
        try {
            $disk->decrypt($scope, $id, random_bytes(32), 'context', 23, hrtime(true) / 1e9 + 5);
            self::fail('A quarantine symbolic link was followed.');
        } catch (\RuntimeException) {
            self::assertSame('owned untouched fixture', file_get_contents($target));
        }
        $this->expectException(\RuntimeException::class);
        $disk->write($scope, '../outside', $this->stream(''), random_bytes(32), 'context', 0, hrtime(true) / 1e9 + 5);
    }
}
