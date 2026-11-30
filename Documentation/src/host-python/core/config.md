# `src/core/config.py`

**Source:** [`src/core/config.py`](../../../../src/core/config.py)

## Settings used by host-only tools

Loads `.env` before constructing a Pydantic `Settings` singleton. Fields are limited to the offline SQLite URL, demo seed switch, trusted initial-admin email, backup-key map/active ID, and positive `BACKUP_MAX_BYTES` bound (maximum 100 GiB). `extra="ignore"` lets this host environment read the shared deployment `.env` without requiring C# settings.

`DATABASE_URL` is a module-level alias for `settings.database_url` consumed by the offline SQLAlchemy initializer. This module does not configure or launch C# service hosts. See [environment reference](../../../config/env_example.md) and [dev-c database preparation](../../../GETTING_STARTED.md).
