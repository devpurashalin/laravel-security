<?php

namespace DevpuraShalin\Security\Tests\Fixtures;

/** Owned, bounded protocol fixture; never an antivirus implementation. */
final class ControlledClamServer
{
    public readonly string $endpoint;

    private int $pid;

    private string $directory;

    public function __construct(string $reply, bool $split = false, bool $stall = false, bool $allowIncomplete = false)
    {
        if (! function_exists('pcntl_fork')) {
            throw new \RuntimeException('Scanner protocol certification requires pcntl.');
        }
        $server = stream_socket_server('tcp://127.0.0.1:0', $number, $message);
        if ($server === false) {
            throw new \RuntimeException('Cannot create owned scanner fixture.');
        }
        $this->endpoint = 'tcp://'.stream_socket_get_name($server, false);
        $this->directory = sys_get_temp_dir().'/shield-clam-protocol-'.bin2hex(random_bytes(8));
        mkdir($this->directory, 0700);
        $pid = pcntl_fork();
        if ($pid === -1) {
            fclose($server);
            rmdir($this->directory);
            throw new \RuntimeException('Cannot fork scanner fixture.');
        }
        if ($pid === 0) {
            try {
                $socket = stream_socket_accept($server, 2);
                fclose($server);
                if ($socket === false) {
                    throw new \RuntimeException('Scanner fixture received no connection.');
                }
                stream_set_timeout($socket, 2);
                if ($stall) {
                    usleep(200000);
                    fclose($socket);
                    exit(0);
                }
                if ($this->read($socket, 10) !== "zINSTREAM\0") {
                    throw new \RuntimeException('Invalid scanner command framing.');
                }
                $bytes = 0;
                $hash = hash_init('sha256');
                $complete = false;
                while ($bytes <= 2097152) {
                    $header = $this->read($socket, 4);
                    if ($header === '' && $allowIncomplete) {
                        break;
                    }
                    if (strlen($header) !== 4) {
                        throw new \RuntimeException('Incomplete scanner chunk framing.');
                    }
                    $length = unpack('Nlength', $header)['length'];
                    if ($length === 0) {
                        $complete = true;
                        break;
                    }
                    if ($length > 32768 || $bytes + $length > 2097152) {
                        throw new \RuntimeException('Scanner fixture chunk bound exceeded.');
                    }
                    $chunk = $this->read($socket, $length);
                    if (strlen($chunk) !== $length) {
                        throw new \RuntimeException('Incomplete scanner chunk.');
                    }
                    hash_update($hash, $chunk);
                    $bytes += $length;
                }
                file_put_contents($this->directory.'/receipt', json_encode(['bytes' => $bytes, 'digest' => hash_final($hash), 'complete' => $complete], JSON_THROW_ON_ERROR));
                if ($complete) {
                    foreach ($split ? str_split($reply) : [$reply] as $chunk) {
                        if (fwrite($socket, $chunk) !== strlen($chunk)) {
                            throw new \RuntimeException('Scanner fixture reply failed.');
                        }
                        if ($split) {
                            usleep(1000);
                        }
                    }
                }
                fclose($socket);
                exit(0);
            } catch (\Throwable $error) {
                fwrite(STDERR, 'Controlled scanner fixture failed: '.$error::class."\n");
                exit(1);
            }
        }
        $this->pid = $pid;
        fclose($server);
    }

    public function finish(): array
    {
        $deadline = hrtime(true) + 3000000000;
        do {
            $done = pcntl_waitpid($this->pid, $status, WNOHANG);
            if ($done === $this->pid) {
                break;
            }
            usleep(10000);
        } while (hrtime(true) < $deadline);
        if ($done !== $this->pid) {
            posix_kill($this->pid, SIGTERM);
            pcntl_waitpid($this->pid, $status);
        }
        try {
            if ($done !== $this->pid || ! pcntl_wifexited($status) || pcntl_wexitstatus($status) !== 0) {
                throw new \RuntimeException('Owned scanner fixture did not complete cleanly.');
            }

            return is_file($this->directory.'/receipt') ? json_decode(file_get_contents($this->directory.'/receipt'), true, 16, JSON_THROW_ON_ERROR) : [];
        } finally {
            foreach (glob($this->directory.'/*') as $file) {
                unlink($file);
            }
            rmdir($this->directory);
        }
    }

    private function read(mixed $socket, int $length): string
    {
        $bytes = '';
        while (strlen($bytes) < $length) {
            $chunk = fread($socket, $length - strlen($bytes));
            if ($chunk === false || $chunk === '') {
                return $bytes;
            }
            $bytes .= $chunk;
        }

        return $bytes;
    }
}
