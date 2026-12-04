<?php

declare(strict_types=1);

namespace DevpuraShalin\Security\Firewall;

use DevpuraShalin\Security\Contracts\FirewallStore;
use DevpuraShalin\Security\Exceptions\ControlUnavailable;
use DevpuraShalin\Security\Services\Redactor;
use DevpuraShalin\Security\Services\State;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;

final class DatabaseFirewallStore implements FirewallStore
{
    public function __construct(private State $state) {}

    public function snapshot(): array
    {
        try {
            $snapshot = $this->state->read($this->state->key('firewall:v2:snapshot'));
            if (is_array($snapshot) && ! $this->state->read($this->state->key('firewall:v2:refreshing'), false)) {
                return $snapshot;
            }

            return $this->locked(fn () => $this->rebuild());
        } catch (\Throwable $error) {
            throw new ControlUnavailable('firewall', $error);
        }
    }

    public function change(string $id, ?array $rule, array $audit): void
    {
        try {
            $this->locked(function () use ($id, $rule, $audit) {
                DB::transaction(function () use ($id, $rule, $audit) {
                    if ($this->revision() === 0) {
                        $this->importLegacy();
                        DB::table('security_firewall_revisions')->where('id', 1)->update(['revision' => 1]);
                    }
                    $cache = $this->state->cache();
                    if (! $cache->forever($this->state->key('firewall:v2:refreshing'), true)) {
                        throw new \RuntimeException('Cannot invalidate firewall snapshot.');
                    }
                    // Remove the old snapshot before committing any authoritative change.
                    $cache->forget($this->state->key('firewall:v2:snapshot'));
                    if ($this->state->read($this->state->key('firewall:v2:snapshot')) !== null) {
                        throw new \RuntimeException('Firewall snapshot invalidation failed.');
                    }
                    DB::table('security_firewall_rules')->where('expires', '>', 0)->where('expires', '<=', now()->timestamp)->delete();
                    $before = DB::table('security_firewall_rules')->where('id', $id)->first();
                    $encrypted = $rule === null ? null : Crypt::encryptString(json_encode($rule, JSON_THROW_ON_ERROR));
                    if ($rule === null) {
                        DB::table('security_firewall_rules')->where('id', $id)->delete();
                    } else {
                        $exists = $before !== null;
                        if (! $exists && DB::table('security_firewall_rules')->count() >= 10000) {
                            throw new \RuntimeException('Firewall restriction capacity exceeded.');
                        }
                        if ($rule['cidr'] && ! $exists && DB::table('security_firewall_rules')->where('cidr', true)->count() >= 256) {
                            throw new \RuntimeException('Firewall network capacity exceeded.');
                        }
                        DB::table('security_firewall_rules')->updateOrInsert(['id' => $id], ['kind' => $rule['kind'], 'type' => $rule['type'], 'cidr' => $rule['cidr'], 'expires' => $rule['expires'], 'encrypted' => $encrypted, 'created_at' => $before->created_at ?? now(), 'updated_at' => now()]);
                    }
                    DB::table('security_firewall_revisions')->where('id', 1)->increment('revision');
                    DB::table('security_audit_logs')->insert(['actor' => $audit['actor'], 'action' => $audit['action'], 'details' => json_encode(['rule' => $id, 'before' => $before?->encrypted, 'after' => $encrypted, 'metadata' => Crypt::encryptString(json_encode($audit, JSON_THROW_ON_ERROR))], JSON_THROW_ON_ERROR), 'created_at' => now()]);
                }, 3);
                // Reacquire the database revision lock and load the latest committed revision.
                // An evicted cache lock can never allow an old writer to republish stale state.
                $this->rebuild();
            });
        } catch (\Throwable $error) {
            throw new ControlUnavailable('firewall', $error);
        }
    }

    private function revision(): int
    {
        // Locking reads use the current committed revision even under MySQL REPEATABLE READ.
        // Do not establish a consistent-read snapshot before waiting for this lock.
        $revision = DB::table('security_firewall_revisions')->where('id', 1)->lockForUpdate()->value('revision');
        if ($revision === null) {
            DB::table('security_firewall_revisions')->insertOrIgnore(['id' => 1, 'revision' => 0]);
            $revision = DB::table('security_firewall_revisions')->where('id', 1)->lockForUpdate()->value('revision');
        }

        return (int) $revision;
    }

    private function rebuild(): array
    {
        DB::transaction(function () {
            if ($this->revision() === 0) {
                $this->importLegacy();
                DB::table('security_firewall_revisions')->where('id', 1)->update(['revision' => 1]);
            }
        }, 3);

        return DB::transaction(function () {
            $revision = $this->revision();
            $rows = DB::table('security_firewall_rules')->where(fn ($q) => $q->where('expires', 0)->orWhere('expires', '>', now()->timestamp))->limit(10001)->get();
            if ($rows->count() > 10000) {
                throw new \RuntimeException('Firewall snapshot capacity exceeded.');
            }
            $rules = [];
            foreach ($rows as $row) {
                $rules[$row->id] = ['kind' => $row->kind, 'type' => $row->type, 'cidr' => (bool) $row->cidr, 'expires' => (int) $row->expires, 'encrypted' => $row->encrypted];
            }
            $snapshot = ['revision' => $revision, 'rules' => $rules];
            $cache = $this->state->cache();
            if (! $cache->forever($this->state->key('firewall:v2:snapshot'), $snapshot)) {
                throw new \RuntimeException('Cannot publish firewall snapshot.');
            }
            $cache->forget($this->state->key('firewall:v2:refreshing'));

            return $snapshot;
        }, 3);
    }

    private function importLegacy(): void
    {
        $legacy = $this->state->read($this->state->key('firewall:index'), []);
        if (! is_array($legacy) || count($legacy) > 10000) {
            throw new \RuntimeException('Invalid legacy firewall index.');
        }
        $redactor = app(Redactor::class);
        foreach ($legacy as $entry) {
            if (! is_array($entry) || ! isset($entry['type'], $entry['identity'], $entry['expires']) || ! in_array($entry['type'], ['ip', 'user', 'token'], true) || ! is_string($entry['identity']) || strlen($entry['identity']) > 256 || ! is_int($entry['expires']) || $entry['expires'] < 0 || ! (is_string($entry['tenant'] ?? null) || ($entry['tenant'] ?? null) === null)) {
                throw new \RuntimeException('Invalid legacy firewall entry.');
            }
            if ($entry['expires'] !== 0 && $entry['expires'] <= now()->timestamp) {
                continue;
            }
            if ($entry['type'] === 'ip') {
                if (! filter_var($entry['identity'], FILTER_VALIDATE_IP)) {
                    throw new \RuntimeException('Invalid legacy firewall address.');
                }
                $entry['identity'] = inet_ntop(inet_pton($entry['identity']));
            }
            $entry = array_merge($entry, ['tenant' => $entry['tenant'] ?? null, 'kind' => 'block', 'cidr' => false, 'reason' => 'legacy cache restriction import', 'actor' => 'migration', 'incident' => null]);
            $id = $redactor->fingerprint(json_encode(['block', $entry['type'], $entry['tenant'], $entry['identity']], JSON_THROW_ON_ERROR));
            // New authoritative rules win if a management operation preceded this import.
            DB::table('security_firewall_rules')->insertOrIgnore(['id' => $id, 'kind' => 'block', 'type' => $entry['type'], 'cidr' => false, 'expires' => $entry['expires'], 'encrypted' => Crypt::encryptString(json_encode($entry, JSON_THROW_ON_ERROR)), 'created_at' => now(), 'updated_at' => now()]);
        }
        if (DB::table('security_firewall_rules')->count() > 10000) {
            throw new \RuntimeException('Legacy import exceeds firewall capacity.');
        }
        if ($legacy !== []) {
            DB::table('security_audit_logs')->insert(['actor' => 'migration', 'action' => 'firewall.legacy_import', 'details' => json_encode(['count' => count($legacy)], JSON_THROW_ON_ERROR), 'created_at' => now()]);
        }
    }

    private function locked(callable $callback): mixed
    {
        $store = $this->state->cache()->getStore();
        if (! $store instanceof LockProvider) {
            throw new \RuntimeException('Firewall management requires a lock-capable shared cache.');
        }

        return $store->lock($this->state->key('firewall:v2:lock'), 30)->block(5, $callback);
    }
}
