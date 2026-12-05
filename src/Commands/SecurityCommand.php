<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Commands;

use DevpuraShalin\Security\Contracts\IdempotencyStore;
use DevpuraShalin\Security\Contracts\RuntimeModeStore;
use DevpuraShalin\Security\Firewall\Firewall;
use DevpuraShalin\Security\Services\ConfigurationAuditor;
use DevpuraShalin\Security\Services\DependencyAuditor;
use DevpuraShalin\Security\Services\IntegrityScanner;
use DevpuraShalin\Security\Services\State;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;

final class SecurityCommand extends Command
{
    private const OPERATIONS = ['install', 'status', 'enable', 'disable', 'mode', 'mode-history', 'mode-reset', 'audit', 'health', 'block', 'blocked', 'unblock', 'trust', 'untrust', 'incidents', 'report', 'prune', 'rules', 'cache-clear', 'integrity-baseline', 'integrity-scan', 'dependencies-audit', 'diagnose', 'idempotency-prune', 'idempotency-resolve'];

    public function __construct(private string $operation)
    {
        $this->signature = 'security:'.$operation.' {value? : Mode, IP address, or rule identifier} {--seconds=900 : Restriction duration; zero means permanent} {--status=201 : Reconciled HTTP outcome for idempotency resolution} {--revision= : Expected runtime mode revision for administrative compare-and-set} {--json : JSON output} {--force : Confirm a sensitive operation non-interactively}';
        $this->description = 'Security Shield: '.$operation;
        parent::__construct();
    }

    public static function commands(): array
    {
        return array_map(fn ($op) => new self($op), self::OPERATIONS);
    }

    public function handle(): int
    {
        try {
            return $this->executeOperation();
        } catch (\InvalidArgumentException $e) {
            $this->error('Invalid security operation arguments.');

            return 2;
        } catch (\Throwable $e) {
            $this->error('Security operation failed: '.$e::class);

            return self::FAILURE;
        }
    }

    private function outputData(mixed $data): void
    {
        $this->line(json_encode($data, JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR));
    }

    private function approved(): bool
    {
        return $this->option('force') || $this->confirm('Confirm '.$this->operation.'?');
    }

    private function executeOperation(): int
    {
        $state = app(State::class);
        $firewall = app(Firewall::class);
        $value = $this->argument('value');
        switch ($this->operation) {
            case 'install':
                $this->call('vendor:publish', ['--tag' => 'security-config']);
                $this->call('vendor:publish', ['--tag' => 'security-migrations']);
                $this->info('Run php artisan migrate. Monitoring is the default. Configure a shared cache, privacy key, trusted proxies, and the public/ document root. No infrastructure files were changed.');

                return 0;
            case 'idempotency-prune':
                $this->outputData(['pruned' => app(IdempotencyStore::class)->prune()]);

                return 0;
            case 'idempotency-resolve':
                $status = filter_var($this->option('status'), FILTER_VALIDATE_INT, ['options' => ['min_range' => 200, 'max_range' => 499]]);
                if (! is_string($value) || ! preg_match('/^[a-f0-9]{64}$/D', $value) || $status === false) {
                    $this->error('A claim fingerprint and valid reconciled HTTP outcome are required.');

                    return 2;
                }
                if (! $this->approved()) {
                    return 1;
                }
                app(IdempotencyStore::class)->resolve($value, $status, 'console-operator');
                $this->outputData(['resolved' => $value, 'status' => $status]);

                return 0;
            case 'status': $this->outputData(['enabled' => config('security.enabled'), 'mode' => $state->mode(), 'runtime' => app(RuntimeModeStore::class)->snapshot(), 'emergency_disable' => config('security.emergency_disable'), 'driver' => config('security.incidents.driver')]);

                return 0;
            case 'enable': case 'disable': case 'mode':
                $mode = match ($this->operation) {
                    'enable' => 'protect','disable' => 'disabled',default => $value
                };
                if (! $mode) {
                    $this->outputData(['mode' => $state->mode(), 'runtime' => app(RuntimeModeStore::class)->snapshot()]);

                    return 0;
                }
                if (! in_array($mode, ['disabled', 'monitor', 'protect', 'strict'], true)) {
                    $this->error('A valid operating mode is required.');

                    return 1; // Preserve the existing public command's failure code.
                }
                if (! $this->approved()) {
                    return 1;
                }
                $snapshot = app(RuntimeModeStore::class)->change($mode, 'console-operator', $this->modeRevision());
                $this->outputData(['mode' => $mode, 'runtime' => $snapshot]);

                return 0;
            case 'mode-history':
                $this->outputData(app(RuntimeModeStore::class)->history());

                return 0;
            case 'blocked': $this->outputData(['configured' => config('security.firewall.blocked'), 'active' => $firewall->entries()]);

                return 0;
            case 'block': case 'unblock': case 'trust': case 'untrust':
                if (! is_string($value) || ! filter_var($value, FILTER_VALIDATE_IP)) {
                    $this->error('A valid IPv4 or IPv6 address is required.');

                    return 2;
                }
                $seconds = filter_var($this->option('seconds'), FILTER_VALIDATE_INT, ['options' => ['min_range' => 0, 'max_range' => 31536000]]);
                if ($seconds === false) {
                    $this->error('Invalid duration.');

                    return 2;
                }
                if (! $this->approved()) {
                    return 1;
                }
                match ($this->operation) {
                    'block' => $firewall->block('ip', $value, $seconds), 'unblock' => $firewall->unblock('ip', $value), 'trust' => $firewall->trust($value, true), 'untrust' => $firewall->trust($value, false)
                };
                $this->outputData(['operation' => $this->operation, 'ip' => $value]);

                return 0;
            case 'audit': case 'diagnose': $findings = app(ConfigurationAuditor::class)->audit();
                $this->outputData($findings);

                return count(array_filter($findings, fn ($f) => in_array($f['severity'], ['high', 'critical']) && $f['certainty'] === 'confirmed')) > 0 ? 1 : 0;
            case 'health':
                $key = $state->key('health:'.bin2hex(random_bytes(8)));
                $state->cache()->put($key, 'ok', 10);
                $ok = $state->cache()->get($key) === 'ok';
                $state->cache()->forget($key);
                $db = 'not configured';
                if (config('security.incidents.driver') === 'database') {
                    DB::connection()->getPdo();
                    $db = 'connected';
                }
                $this->outputData(['cache' => $ok, 'database' => $db, 'queue' => config('queue.default'), 'middleware' => config('security.middleware')]);

                return $ok ? 0 : 1;
            case 'incidents': $this->outputData(DB::table('security_incidents')->orderByDesc('last_seen')->limit(100)->get());

                return 0;
            case 'report': $this->outputData(DB::table('security_incidents')->selectRaw('action, count(*) as incidents, sum(occurrences) as occurrences')->groupBy('action')->get());

                return 0;
            case 'prune':
                if (! $this->approved()) {
                    return 1;
                }
                $count = DB::table('security_incidents')->where('last_seen', '<', now()->subDays(max(1, (int) config('security.incidents.retention_days'))))->delete();
                $this->outputData(['deleted' => $count]);

                return 0;
            case 'rules': $this->outputData(['disabled' => config('security.disabled_rules'), 'weights' => config('security.weights'), 'custom_detectors' => config('security.detectors')]);

                return 0;
            case 'cache-clear': case 'mode-reset':
                // Deliberately does not flush the shared host cache or firewall entries.
                if (! $this->approved()) {
                    return 1;
                }
                // Preserve the approved legacy command's explicit reset behavior,
                // but make the change durable and audited rather than cache-only.
                $snapshot = app(RuntimeModeStore::class)->change(null, 'console-operator', $this->modeRevision());
                if ($this->option('json')) {
                    $this->outputData(['mode' => $state->mode(), 'runtime' => $snapshot]);
                } else {
                    $this->info('Runtime mode override explicitly reset to configuration and audited. Restrictions and counters retained.');
                }

                return 0;
            case 'integrity-baseline': if (! $this->approved()) {
                return 1;
            } $this->outputData(['files' => app(IntegrityScanner::class)->baseline()]);

                return 0;
            case 'integrity-scan': $changes = app(IntegrityScanner::class)->scan();
                $this->outputData($changes);

                return $changes ? 1 : 0;
            case 'dependencies-audit': $result = app(DependencyAuditor::class)->audit();
                $this->outputData($result);

                return $result['exit_code'] === 0 ? 0 : 1;
        }

        return 2;
    }

    private function modeRevision(): ?int
    {
        $value = $this->option('revision');
        if ($value === null) {
            return null;
        }
        $revision = filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]);
        if ($revision === false) {
            throw new \InvalidArgumentException('A nonnegative runtime mode revision is required.');
        }

        return $revision;
    }
}
