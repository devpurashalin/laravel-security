<?php

namespace DevpuraShalin\Security\Tests\Unit;

use DevpuraShalin\Security\Contracts\TimedProcessRunner;
use DevpuraShalin\Security\Http\DnsRecordCollector;
use DevpuraShalin\Security\Services\SymfonyProcessRunner;
use DevpuraShalin\Security\Services\SystemDnsResolver;
use DevpuraShalin\Security\Tests\TestCase;
use Symfony\Component\Process\Exception\ProcessTimedOutException;

final class BoundedDnsTest extends TestCase
{
    public function test_collector_follows_bounded_aliases_and_preserves_every_address_for_policy(): void
    {
        $calls = [];
        $addresses = (new DnsRecordCollector)->collect('example.com', function (string $host) use (&$calls) {
            $calls[] = $host;

            return $host === 'example.com'
                ? [['target' => 'edge.example.com.']]
                : [['ip' => '93.184.216.34'], ['ipv6' => '2606:4700:4700::1111'], ['ip' => '127.0.0.1']];
        });
        self::assertSame(['example.com', 'edge.example.com'], $calls);
        self::assertSame(['93.184.216.34', '2606:4700:4700::1111', '127.0.0.1'], $addresses);
    }

    public function test_alias_cycles_without_addresses_fail_visibly(): void
    {
        $this->expectException(\RuntimeException::class);
        (new DnsRecordCollector)->collect('example.com', fn () => [['target' => 'example.com']]);
    }

    public function test_dns_record_and_alias_budgets_cannot_expand_without_bound(): void
    {
        $this->expectException(\RuntimeException::class);
        (new DnsRecordCollector)->collect('example.com', fn () => array_fill(0, 65, ['ip' => '93.184.216.34']));
    }

    public function test_timed_process_preserves_real_exit_and_stderr_without_shell_interpolation(): void
    {
        $result = (new SymfonyProcessRunner)->runTimed([PHP_BINARY, '-n', '-r', 'fwrite(STDOUT,"ok"); fwrite(STDERR,"diagnostic"); exit(3);'], base_path(), 1.0, 100);
        self::assertSame(['exit_code' => 3, 'output' => 'ok', 'stderr' => 'diagnostic'], $result);
    }

    public function test_timed_process_enforces_a_fractional_deadline(): void
    {
        $started = microtime(true);
        try {
            (new SymfonyProcessRunner)->runTimed([PHP_BINARY, '-n', '-r', 'usleep(2000000);'], base_path(), .05, 100);
            self::fail('A DNS process cannot overrun its deadline.');
        } catch (ProcessTimedOutException) {
            self::assertLessThan(2, microtime(true) - $started);
        }
    }

    public function test_child_output_is_bounded_before_it_can_fill_process_buffers(): void
    {
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('output exceeds');
        (new SymfonyProcessRunner)->runTimed([PHP_BINARY, '-n', '-r', 'fwrite(STDOUT,str_repeat("x",100000)); usleep(2000000);'], base_path(), 1.0, 100);
    }

    public function test_system_resolver_passes_a_bounded_array_command_to_an_isolated_worker(): void
    {
        $runner = new class implements TimedProcessRunner
        {
            public array $observed = [];

            public function run(array $arguments, string $directory, int $timeout): array
            {
                throw new \LogicException('An unbounded runner must never be selected.');
            }

            public function runTimed(array $arguments, string $directory, float $timeout, int $outputLimit = 65536): array
            {
                $this->observed = [$arguments, $timeout, $outputLimit];

                return ['exit_code' => 0, 'output' => '["93.184.216.34","127.0.0.1"]', 'stderr' => ''];
            }
        };
        app()->instance(TimedProcessRunner::class, $runner);
        self::assertSame(['93.184.216.34', '127.0.0.1'], (new SystemDnsResolver)->resolveWithin('example.com', .25));
        self::assertSame(.25, $runner->observed[1]);
        self::assertSame(65536, $runner->observed[2]);
        self::assertContains('-n', $runner->observed[0]);
        self::assertSame('example.com', end($runner->observed[0]));
    }

    public function test_literal_addresses_need_no_dns_process(): void
    {
        self::assertSame(['2001:db8::1'], (new SystemDnsResolver)->resolveWithin('2001:0db8::1', .25));
    }

    public function test_dns_warning_or_nonzero_exit_is_never_reported_as_clean_resolution(): void
    {
        app()->instance(TimedProcessRunner::class, new class implements TimedProcessRunner
        {
            public function run(array $arguments, string $directory, int $timeout): array
            {
                throw new \LogicException('Unexpected unbounded runner.');
            }

            public function runTimed(array $arguments, string $directory, float $timeout, int $outputLimit = 65536): array
            {
                return ['exit_code' => 0, 'output' => '["93.184.216.34"]', 'stderr' => 'DNS warning'];
            }
        });
        $this->expectException(\RuntimeException::class);
        (new SystemDnsResolver)->resolve('example.com');
    }

    public function test_real_isolated_worker_rejects_bad_input_without_a_network_lookup(): void
    {
        $worker = dirname(__DIR__, 2).'/resources/dns-worker.php';
        $result = (new SymfonyProcessRunner)->runTimed([PHP_BINARY, '-n', $worker, 'invalid@destination'], base_path(), 1.0);
        self::assertSame(1, $result['exit_code']);
        self::assertSame('', $result['output']);
        self::assertStringContainsString('DNS resolution failed', $result['stderr']);
        self::assertStringNotContainsString('invalid@destination', $result['stderr']);
    }
}
