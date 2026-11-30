# `src/core/restore_control.py`

**Source:** [`src/core/restore_control.py`](../../../../src/core/restore_control.py)

## Host-side restore coordination primitives

This retained Python module supports the offline restore/migration tooling and uses the same shared data-volume convention as the C# restore coordinator. It writes `.restore-control/active-restore.json`, per-request progress under `requests/`, and Worker/Webhook heartbeat files under `process-status/`, using 0700 directories, 0600 temporary files, fsync, and atomic replacement.

API request/background writer counters are process-local `Condition`-protected counters; `begin_*` rejects work when the shared marker exists and `end_*` clamps counts at zero/wakes waiters. `api_background_writer()` wraps a detached write task. `begin_restore` creates a random UUID marker and initial progress, refusing a second marker. `update_restore` requires a matching ID, truncates messages to 500 characters, and clamps percent. `finish_restore` writes terminal state and clears only the matching marker.

Status lookup requires a valid UUID and expires progress after 24 hours; Worker/Webhook heartbeats must match the restore ID and be at most 10 seconds old. `_read_json` treats absent/corrupt/non-object files as missing. This module does not pause a service itself; API, Worker, Webhook, and offline restore orchestration must participate. The active runtime uses the C# `SqliteRestoreMaintenanceControl` implementation. See [restore operations](../../../MAINTENANCE.md#restore-and-disaster-recovery).
