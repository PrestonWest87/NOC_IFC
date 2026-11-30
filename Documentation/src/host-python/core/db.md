# `src/core/db.py`

**Source:** [`src/core/db.py`](../../../../src/core/db.py)

## Offline SQLite initializer

This module exists for host-side schema preparation and legacy backup maintenance, not as the application runtime's ORM/request database layer. `validate_database_url` rejects non-SQLite SQLAlchemy URLs. The module-level engine uses `NullPool`, `check_same_thread=False`, and 30-second connection timeout; `SessionLocal` is a short-lived SQLAlchemy session factory for bootstrap/migration tools.

`init_db()` runs `migration_runner.run_migrations(engine)` first, then configures SQLite pragmas, then invokes `ensure_bootstrap_data(SessionLocal)`. Persistent WAL is retried up to three times with increasing 0.5-second backoff. Each new NullPool connection receives `synchronous=NORMAL`, `cache_size=-16000`, `temp_store=MEMORY`, and `mmap_size=67108864`.

Migration failures propagate and prevent the host preparation command from reporting success. C# API/Worker/Webhook do not call this module on startup; they use the .NET raw-SQLite adapters and refuse readiness unless the expected Alembic head is already installed. See [migration compatibility](../../../MIGRATION_COMPATIBILITY.md).
