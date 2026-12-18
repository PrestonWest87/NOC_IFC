# `NocIfc.Migrator/Program.cs`

**Source:** [`src/NocIfc.Migrator/Program.cs`](../../../src/NocIfc.Migrator/Program.cs)

## Purpose

A console host for database migration, offline restore, and the long-running staged-restore preparer. Compose runs the default one-shot command as `migrate`; `api`, `worker`, `webhook`, and `restore-preparer` start only after it exits successfully (`service_completed_successfully`). The separate `restore-preparer` service runs this same image in `restore-worker` mode. It reads configuration from environment variables only.

## Commands

| Invocation | Behavior |
|---|---|
| no arguments | Creates, adopts (Alembic `20261125_0025`), or migrates `DATABASE_URL` with [`DatabaseMigrator`](../NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseMigrator.md). A new database requires `DEFAULT_ADMIN_PASSWORD` and is created with mode `0600`. It then enables WAL and runs [`DatabaseSeeder`](../NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.md) with `DEFAULT_ADMIN_PASSWORD`, `DEFAULT_ADMIN_EMAIL`, and `DEMO_SEED_DATA` (`1`/`true`/`yes`/`on`). |
| `rescore-articles --dry-run` | Reports pending, legacy-scored, legacy-status, and unscored article counts without writes. |
| `rescore-articles --apply --maintenance-confirmed` | Rescores in transactions of at most 100 rows and prints counts as JSON. Requires an operator-verified backup and stopped API/Worker/Webhook writers. Returns 2 while rows remain unscored or pending so they can be corrected and retried. |
| `restore <package.nocbackup> --maintenance-confirmed` | Offline restore for when the UI restore cannot run. It marks any pending UI restore as superseded, then stages, migrates, and installs the encrypted package through [`SqliteBackupManager`](../NocIfc.Infrastructure/BackupRestore/SqliteBackupManager.md), with the usual pre-restore safety backup and credential invalidation. It prints the result as JSON. Without the confirmation flag it refuses. |
| `restore-worker` | Runs until shutdown and prepares queued staged packages one at a time using `SqliteBackupManager`. It is idle until a `stage-*.nocbackup` file is created, renamed into place, or deleted in `backups/staged`; while a queued package is blocked by the backup lock or an active restore it rechecks every five seconds, and otherwise rechecks silently every five minutes in case a filesystem event was missed. It logs no idle heartbeat. Preparation state is written beside each staged package for the API/UI to poll. It shares the data volume and backup lock; it does not call the Docker API or require a Docker socket. |
| anything else | Prints usage and exits 1 without touching the database. |

Run the one-shot offline restore only while API, Worker, Webhook, and `restore-preparer` are stopped: `./compose-main.sh run --rm migrate restore /app/data/backups/<file> --maintenance-confirmed`.
