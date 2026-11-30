# `src/core/migration_runner.py`

**Source:** [`src/core/migration_runner.py`](../../../../src/core/migration_runner.py)

## Migration execution

`run_migrations(engine)` rejects non-SQLite engines, configures Alembic from the repository's `alembic.ini`/`migrations/`, then runs `alembic upgrade head` on a connection from the supplied engine. It does not embed migration logic or downgrade/repair arbitrary schemas.

File-backed SQLite migrations use an exclusive POSIX `flock` on `<database>.migration.lock` (mode 0600) so API/Worker/Webhook deployment preparation cannot race across processes. The connection is acquired after the lock, so a waiting process re-reads current Alembic state after the first runner finishes. Empty/in-memory URLs use a process-local `RLock`, which does not coordinate across processes. Errors propagate to `init_db`.

The current head is `20261125_0025`; per-revision compatibility and retry guarantees are in [Migration Compatibility](../../../MIGRATION_COMPATIBILITY.md). The lock implementation is POSIX-specific by design for the Linux host/container workflow.
