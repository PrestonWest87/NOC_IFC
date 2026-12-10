# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteInternalRiskStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteInternalRiskStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteInternalRiskStore.cs)

## Inventory and snapshots

Implements `IInternalRiskStore` over `hardware_assets`, `software_assets`, `internal_risk_snapshots`, and the `system_config.last_internal_risk` compatibility mirror.

- `GetAssetInventoryAsync` reads hardware IP/name/OS identity fields and software names in stable ID order; raw vulnerability counters are not part of this use-case projection.
- `GetLatestAsync` returns the most recently timestamped snapshot with parsed hardware/software JSON arrays, then adds the current persisted scoring mode. If no snapshot exists, it returns `null`.
- `GetHistoryAsync` returns score/risk points from the supplied UTC cutoff in ascending timestamp order.
- `SaveSnapshotAsync` inserts the snapshot JSON/summary and bounded `scoring_details_json`, then updates `last_internal_risk` in one transaction.

Snapshot JSON is expected to be arrays; malformed JSON throws rather than silently presenting partial risk details. The scoring details capture the assessment inputs and source completeness used at calculation time. The application feature owns asset deduplication, version-aware OSINT/KEV matching, scoring overrides, and failure-notice safeguards. Retention is applied by [`SqliteDangerZoneStore`](SqliteDangerZoneStore.md).
