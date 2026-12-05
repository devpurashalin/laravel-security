# Operations and commands

All commands return meaningful status codes (0 success/clean, 1 rejected/failed/findings as appropriate, 2 invalid input). Operational data is emitted as JSON; `--json` is accepted for scripting. Errors contain exception class rather than potentially secret exception text. Use application logs and safe local debugging to investigate.

| Command | Effect |
|---|---|
| security:install | Idempotently publish configuration and migrations; does not migrate automatically. |
| security:status | Enabled/mode/emergency/storage information. |
| security:enable / disable | Confirmed durable, versioned mode override to protect/disabled. |
| security:mode [value] | Read or set disabled/monitor/protect/strict; optional --revision compare-and-set. |
| security:audit / diagnose | Confirmed and unverified configuration findings with remediation. |
| security:health | Actual cache write/read and optional incident DB connectivity; queue configuration name. |
| security:block IP --seconds=900 | Confirm temporary IP restriction; seconds=0 is permanent cache state. |
| security:unblock IP | Confirm removal. |
| security:blocked | Configured CIDRs and currently indexed active restrictions. |
| security:trust / untrust IP | Confirm manual trusted-IP cache policy. |
| security:incidents | Most recent 100 rows; trusted CLI operator global view. |
| security:report | Aggregates by action. |
| security:prune | Confirm deletion of expired incident rows. |
| security:rules | List configured disabled rules, weights and custom detector classes. |
| security:cache-clear | Confirm removal of mode override only; does not flush host cache or restrictions. |
| security:integrity-baseline | Confirm snapshot replacement from configured directories. |
| security:integrity-scan | Compare current inventory; write change history; exit 1 for changes. |
| security:dependencies-audit | Execute bounded `composer audit --locked --format=json`; nonzero on advisory/error. |

Sensitive commands prompt unless `--force` is explicitly supplied. Scheduled workflows should specify appropriate confirmation policy; never automatically approve a new integrity baseline. Mode overrides and restrictions now have database authority; see runtime-modes.md and durable-firewall.md. Mode-history reads bounded version history; mode-reset explicitly restores configuration. Cache-clear retains its approved legacy mode-reset behavior and audits it. Edge controls remain necessary for infrastructure-served traffic.

Example host scheduler entries:

```php
Schedule::command('security:integrity-scan --json')->hourly()->withoutOverlapping();
Schedule::command('security:dependencies-audit --json')->daily()->withoutOverlapping();
Schedule::command('security:prune --force')->daily()->withoutOverlapping();
```

The package does not add scheduled tasks automatically. Capture nonzero exit codes and alert through your operations system. Integrity scan does not modify scanned files. Composer audit never updates dependencies. Audit failures must not be interpreted as a clean result. Install Composer in the scheduled worker image and provision trusted network access to advisory sources.

For tests, use `SHIELD_DB_DRIVER=mysql|pgsql`, `SHIELD_DB_HOST`, `SHIELD_DB_PORT`, `SHIELD_DB_DATABASE`, `SHIELD_DB_USERNAME`, `SHIELD_DB_PASSWORD`, optionally `SHIELD_DB_SOCKET`. **Use an empty disposable database**: Testbench runs migrations and rollback. Redis integration uses database 14 and randomized prefixes with `SHIELD_REDIS_HOST` or `SHIELD_REDIS_SOCKET`. Never point tests at production infrastructure.
