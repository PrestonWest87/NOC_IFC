# `src/core/bootstrap.py`

**Source:** [`src/core/bootstrap.py`](../../../../src/core/bootstrap.py)

## Host bootstrap boundary

`ensure_bootstrap_data(session_factory)` runs after Alembic migrations during explicit host database preparation. It does not create schema, start a service, score articles, or run scheduled jobs. Each seed stage is independently caught/logged so one optional seed failure does not suppress later categories or mark a migration revision complete.

## Seed stages

- `_seed_roles_and_admin` builds site-type choices from built-in names plus stored facility types, ensures built-in administrator grants, creates analyst/viewer/user-admin role defaults only when missing, and applies the one-time `permission_catalog_version` conversion. Custom role grants are not repeatedly broadened. `Operational Email` is excluded from the analyst baseline and remains an explicit grant.
- Initial admin creation requires no existing user and a non-empty `DEFAULT_ADMIN_PASSWORD`; BCrypt hash is stored with bootstrap identity/defaults. A syntactically valid trusted `DEFAULT_ADMIN_EMAIL` may verify an email-less bootstrap admin; conflict/mismatched pending requests are handled conservatively and the event is audited.
- `_seed_feeds` and `_seed_keywords` insert only missing built-ins; operator feed state and keyword weights are preserved.
- `_seed_demo_assets` runs only when `DEMO_SEED_DATA` is true and seeds each inventory only when that table is empty.
- `SystemConfig` is inserted if still absent after role/bootstrap logic.

The role/admin seed and each later category use SQLAlchemy sessions; errors are logged with stage context. C# Operational Email templates seed through their application store, not this Python helper. See [database preparation](../../../GETTING_STARTED.md).
