<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Commands;

use DevpuraShalin\Security\Contracts\IdempotencyStore;
use DevpuraShalin\Security\Contracts\IncidentArchiveStore;
use DevpuraShalin\Security\Contracts\IncidentExportStore;
use DevpuraShalin\Security\Contracts\QuarantineStore;
use DevpuraShalin\Security\Contracts\RuntimeModeStore;
use DevpuraShalin\Security\Firewall\Firewall;
use DevpuraShalin\Security\Services\ConfigurationAuditor;
use DevpuraShalin\Security\Services\DependencyAuditor;
use DevpuraShalin\Security\Services\IncidentDatabase;
use DevpuraShalin\Security\Services\IncidentFindingIndex;
use DevpuraShalin\Security\Services\IncidentRetention;
use DevpuraShalin\Security\Services\IncidentScope;
use DevpuraShalin\Security\Services\IntegrityScanner;
use DevpuraShalin\Security\Services\LegacyIncidentAdopter;
use DevpuraShalin\Security\Services\State;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;

final class SecurityCommand extends Command
{
    private const OPERATIONS = ['install', 'status', 'enable', 'disable', 'mode', 'mode-history', 'mode-reset', 'audit', 'health', 'block', 'blocked', 'unblock', 'trust', 'untrust', 'incidents', 'report', 'prune', 'rules', 'cache-clear', 'integrity-baseline', 'integrity-scan', 'dependencies-audit', 'diagnose', 'idempotency-prune', 'idempotency-resolve', 'quarantine-list', 'quarantine-inspect', 'quarantine-reject', 'quarantine-rescan', 'quarantine-prune', 'incident-exports-prune', 'incident-export-build', 'incidents-reindex', 'incidents-adopt', 'incident-archives-prune'];

    public function __construct(private string $operation)
    {
        $this->signature = 'security:'.$operation.' {value? : Mode, identity or opaque record identifier} {--seconds=900 : Restriction duration; zero means permanent} {--status=201 : Reconciled HTTP outcome for idempotency resolution} {--revision= : Expected runtime mode revision for administrative compare-and-set} {--tenant= : Trusted tenant identifier for console quarantine administration} {--all-tenants : Explicit application-wide quarantine maintenance scope} {--limit=25 : Bounded quarantine page or maintenance batch size} {--confirm-legacy-ownership : Assert completed review of the whole legacy aggregate and its occurrences} {--allow-unattributed : Explicitly adopt reviewed legacy data without an application label} {--reason= : Bounded administrative review justification} {--json : JSON output} {--force : Confirm a sensitive operation non-interactively}';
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
        $value = $this->argument('value');
        if (str_starts_with($this->operation, 'quarantine-')) {
            return $this->quarantineOperation($value);
        }
        $firewall = app(Firewall::class);
        switch ($this->operation) {
            case 'incident-archives-prune':
                if (! $this->approved()) {
                    return 1;
                }
                $limit = filter_var($this->option('limit'), FILTER_VALIDATE_INT);
                if ($limit === false) {
                    throw new \InvalidArgumentException('Invalid archive prune budget.');
                }
                $this->outputData(['deleted' => app(IncidentArchiveStore::class)->prune($limit)]);

                return 0;
            case 'incidents-adopt':
                if (! $this->approved()) {
                    return 1;
                }
                $reason = $this->option('reason');
                if (! is_string($value) || ! is_string($reason)) {
                    throw new \InvalidArgumentException('Missing legacy review arguments.');
                }
                $this->outputData(app(LegacyIncidentAdopter::class)->adopt($value, 'console', $reason, (bool) $this->option('confirm-legacy-ownership'), (bool) $this->option('allow-unattributed')));

                return 0;
            case 'incidents-reindex':
                if (! $this->approved()) {
                    return 1;
                }
                $limit = filter_var($this->option('limit'), FILTER_VALIDATE_INT);
                if ($limit === false || $limit < 1 || $limit > 1000) {
                    throw new \InvalidArgumentException('Invalid index rebuild limit.');
                }
                $this->outputData(['indexed' => app(IncidentFindingIndex::class)->rebuild($limit, 'console')]);

                return 0;
            case 'incident-exports-prune':
                if (! $this->approved()) {
                    return 1;
                }
                $limit = filter_var($this->option('limit'), FILTER_VALIDATE_INT);
                if ($limit === false || $limit < 1 || $limit > 100) {
                    throw new \InvalidArgumentException('Invalid export prune limit.');
                }
                $this->outputData(['deleted' => app(IncidentExportStore::class)->prune($limit)]);

                return 0;
            case 'incident-export-build':
                if (! $this->approved()) {
                    return 1;
                }
                if (! is_string($value)) {
                    throw new \InvalidArgumentException('Missing export identifier.');
                }
                app(IncidentExportStore::class)->process($value);
                $this->outputData(['processed' => true]);

                return 0;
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
            case 'incidents': $this->outputData(IncidentDatabase::connection()->table('security_incidents')->where('application_scope', IncidentScope::application())->orderByDesc('last_seen')->limit(100)->get());

                return 0;
            case 'report': $this->outputData(IncidentDatabase::connection()->table('security_incidents')->where('application_scope', IncidentScope::application())->selectRaw('action, count(*) as incidents, sum(occurrences) as occurrences')->groupBy('action')->get());

                return 0;
            case 'prune':
                if (! $this->approved()) {
                    return 1;
                }
                $limit = filter_var($this->option('limit'), FILTER_VALIDATE_INT);
                $tenant = $this->option('tenant');
                if ($limit === false) {
                    throw new \InvalidArgumentException('Invalid incident retention arguments.');
                }
                $this->outputData(app(IncidentRetention::class)->run($limit, $tenant, (bool) $this->option('all-tenants')));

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

    private function quarantineOperation(mixed $value): int
    {
        $tenant = $this->option('tenant');
        $all = (bool) $this->option('all-tenants');
        $limit = filter_var($this->option('limit'), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => $this->operation === 'quarantine-inspect' ? 25 : 100]]);
        if ($limit === false || ($tenant !== null && ($tenant === '' || strlen($tenant) > 255)) || ($all && $tenant !== null) || ($value !== null && (! is_string($value) || ! preg_match('/^[a-f0-9]{32}$/D', $value)))) {
            $this->error('Invalid quarantine identifier, scope or bounded batch size.');

            return 2;
        }
        if ($this->operation === 'quarantine-prune' && $value !== null) {
            $this->error('Pruning uses expiry and an explicit tenant scope, not a file identifier.');

            return 2;
        }
        if ($this->operation !== 'quarantine-list' && $all && $value !== null) {
            $this->error('Individual operations require --tenant; --all-tenants is for listing or batch maintenance.');

            return 2;
        }
        if (in_array($this->operation, ['quarantine-reject', 'quarantine-rescan'], true) && $value === null) {
            $this->error('A quarantine file identifier is required.');

            return 2;
        }
        if ($this->operation !== 'quarantine-list' && ! $this->approved()) {
            return 1;
        }
        $store = app(QuarantineStore::class);
        switch ($this->operation) {
            case 'quarantine-list':
                $this->outputData($store->listing($tenant, $limit, $value, $all));

                return 0;
            case 'quarantine-inspect':
                $results = $value === null ? $store->inspectPending($limit, 'console-operator', $tenant, $all) : [$store->inspect($value, $tenant, 'console-operator')];
                $this->outputData(['inspections' => $results]);

                return count(array_filter($results, fn ($row) => $row['status'] === 'manual_review' || $row['scanner'] === 'unavailable' || in_array('upload.scanner_unavailable', $row['inspection_issues'], true))) > 0 ? 1 : 0;
            case 'quarantine-reject': case 'quarantine-rescan':
                $this->outputData($store->review($value, $tenant, $this->operation === 'quarantine-reject' ? 'reject' : 'rescan', 'console-operator'));

                return 0;
            case 'quarantine-prune':
                $this->outputData(['deleted' => $store->prune($limit, $tenant, $all)]);

                return 0;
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
