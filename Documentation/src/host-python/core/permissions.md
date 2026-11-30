# `src/core/permissions.py`

**Source:** [`src/core/permissions.py`](../../../../src/core/permissions.py)

## Shared permission contract adapter

Loads `contracts/permission_catalog.json` once at module import and exposes its `pages`, `actions`, and grouped `tabs`. Derived lists are `PAGE_KEYS`, `ACTION_KEYS`, `TAB_KEYS`, and `ADMIN_ACTIONS` (all action and tab keys). `public_permission_catalog()` returns the canonical structure consumed by the role editor.

This module is retained for host-side bootstrap permission migration; the active C# API reads the same JSON catalog through its own application adapter. The file does not enforce a request grant. Server-side authorization is authoritative in C# permission filters/use cases; frontend checks only control visibility. See [`PERMISSIONS.md`](../../../PERMISSIONS.md) and `contracts/permission_catalog.json`.
