<?php

namespace DevpuraShalin\Security\Tests\Fixtures;

use DevpuraShalin\Security\Contracts\DnsResolver;
use DevpuraShalin\Security\Contracts\OutgoingDestinationPolicy;
use DevpuraShalin\Security\Data\ResolvedDestination;
use DevpuraShalin\Security\Http\LaravelHttpTransport;
use DevpuraShalin\Security\Http\SafeHttpClient;
use Symfony\Component\Process\Process;

final class ControlledHttpServer
{
    public readonly string $directory;

    private Process $process;

    private array $ports;

    public function __construct()
    {
        $this->directory = sys_get_temp_dir().'/shield-http-'.bin2hex(random_bytes(8));
        mkdir($this->directory, 0700);
        try {
            $config = "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=fixture.test\n[ext]\nsubjectAltName=DNS:fixture.test,DNS:other-fixture.test\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,keyEncipherment,keyCertSign\n";
            file_put_contents($this->directory.'/openssl.cnf', $config);
            $certificate = new Process(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', $this->directory.'/key.pem', '-out', $this->directory.'/cert.pem', '-days', '1', '-config', $this->directory.'/openssl.cnf']);
            $certificate->setTimeout(10)->mustRun();
            chmod($this->directory.'/key.pem', 0600);
            $this->process = new Process(['python3', __DIR__.'/http-server.py', $this->directory, $this->directory.'/cert.pem', $this->directory.'/key.pem']);
            $this->process->setTimeout(null)->start();
            $deadline = microtime(true) + 5;
            while (! is_file($this->directory.'/ready.json')) {
                if (! $this->process->isRunning() || microtime(true) > $deadline) {
                    throw new \RuntimeException('Owned HTTP fixture failed: '.$this->process->getErrorOutput());
                }
                usleep(10000);
            }
            $this->ports = json_decode(file_get_contents($this->directory.'/ready.json'), true, 4, JSON_THROW_ON_ERROR);
        } catch (\Throwable $error) {
            $this->close();
            throw $error;
        }
    }

    public function url(string $path, bool $tls = true, string $host = 'fixture.test'): string
    {
        return ($tls ? 'https' : 'http').'://'.$host.':'.$this->ports[$tls ? 'https' : 'http'].$path;
    }

    public function client(bool $trustCertificate = true): SafeHttpClient
    {
        $ports = $this->ports;
        $policy = new class($ports) implements OutgoingDestinationPolicy
        {
            public function __construct(private array $ports) {}

            public function resolve(string $url, float $remainingSeconds): ResolvedDestination
            {
                $parts = parse_url($url);
                if (! $parts || ! in_array($parts['host'] ?? '', ['fixture.test', 'other-fixture.test', 'wrong-fixture.test'], true) || ! isset($this->ports[$parts['scheme'] ?? '']) || ($parts['port'] ?? 0) !== $this->ports[$parts['scheme']] || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])) {
                    throw new \InvalidArgumentException('Only owned fixture listeners are permitted.');
                }

                return new ResolvedDestination($url, $parts['host'], $parts['port'], '127.0.0.1');
            }
        };

        return new SafeHttpClient(new class implements DnsResolver
        {
            public function resolve(string $host): array
            {
                throw new \LogicException('The fixture policy supplies its explicit owned pin.');
            }
        }, $policy, new LaravelHttpTransport($trustCertificate ? $this->directory.'/cert.pem' : null));
    }

    public function requests(): array
    {
        $file = $this->directory.'/requests.jsonl';

        return ! is_file($file) ? [] : array_map(fn ($line) => json_decode($line, true, 16, JSON_THROW_ON_ERROR), file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES));
    }

    public function close(): void
    {
        if (isset($this->process)) {
            $this->process->stop(0);
        }
        if (is_dir($this->directory)) {
            foreach (glob($this->directory.'/*') as $file) {
                unlink($file);
            }
            rmdir($this->directory);
        }
    }

    public function __destruct()
    {
        $this->close();
    }
}
