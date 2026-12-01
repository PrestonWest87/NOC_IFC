# `NocIfc.Migrator/Program.cs`

**Source:** [`src/NocIfc.Migrator/Program.cs`](../../../src/NocIfc.Migrator/Program.cs)

## Purpose

A one-shot console host that owns database preparation. Compose runs it as the `migrate` service; `api`, `worker`, and `webhook` start only after it exits successfully (`service_completed_successfully`). It reads configuration from environment variables only and exits 1 on any failure.

## Commands

| Invocation | Behavior |
|---|---|
| no arguments | Creates, adopts (Alembic `20261125_0025`), or migrates `DATABASE_URL` with [`DatabaseMigrator`](../NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseMigrator.md). A new database requires `DEFAULT_ADMIN_PASSWORD` and is created with mode `0600`. It then enables WAL and runs [`DatabaseSeeder`](../NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.md) with `DEFAULT_ADMIN_PASSWORD`, `DEFAULT_ADMIN_EMAIL`, and `DEMO_SEED_DATA` (`1`/`true`/`yes`/`on`). |
| `restore <package.nocbackup> --maintenance-confirmed` | Offline restore for when the UI restore cannot run. It marks any pending UI restore as superseded, then stages, migrates, and installs the encrypted package through [`SqliteBackupManager`](../NocIfc.Infrastructure/BackupRestore/SqliteBackupManager.md), with the usual pre-restore safety backup and credential invalidation. It prints the result as JSON. Without the confirmation flag it refuses. |
| anything else | Prints usage and exits 1 without touching the database. |

Run it only while the API, Worker, and Webhook are stopped: `docker compose run --rm migrate` or `docker compose run --rm migrate restore /app/data/backups/<file> --maintenance-confirmed`.
