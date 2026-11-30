# `src/core/paths.py`

**Source:** [`src/core/paths.py`](../../../../src/core/paths.py)

## Persistent path resolution

`sqlite_database_path(database_url=None)` parses the supplied/default settings URL, rejects non-SQLite databases, returns `None` for empty/`:memory:` database paths, resolves relative paths against the repository root, and returns a canonical absolute file path. `application_data_dir` returns the database parent directory or repository `data/` for an in-memory database.

The host tools use the same path rules as the configured `data-dev-c` database. C# `SqliteConnectionFactory` independently resolves its runtime path; keep both behaviors aligned when changing deployment layouts.
