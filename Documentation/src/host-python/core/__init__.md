# `src/core/__init__.py`

**Source:** [`src/core/__init__.py`](../../../../src/core/__init__.py)

This package marker describes retained host-side configuration, SQLite migration/bootstrap, permission-catalog loading, filesystem paths, encrypted backup, and restore coordination. It does not import or start the removed Python API, scheduler, webhook, or worker runtime. Entry points are invoked explicitly by `tools/offline-python`; per-script references are intentionally excluded. See [host tooling operations](../../../MAINTENANCE.md#database-initialization-and-migrations).
