# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteAssetInventoryStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAssetInventoryStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAssetInventoryStore.cs)

## Replacement operations

Implements `IAssetInventoryStore` for administrator CSV imports. `ReplaceSoftwareAssetsAsync` deletes all `software_assets` rows and inserts the supplied names with a current UTC `last_updated`, inside one transaction. `ReplaceHardwareAssetsAsync` similarly replaces all `hardware_assets` rows. For CSV export, `GetSoftwareNamesAsync` returns names sorted, and `GetHardwareAssetsAsync` returns each row's `HardwareColumns` values (null for empty) sorted by IP address.

## Hardware column handling

Hardware values are restricted to the explicit `HardwareColumns` allowlist. Count fields default to zero, risk fields to `0d`, and `last_updated` to the current UTC time when omitted. If the parsed import row includes `id`, it is included in the insert; otherwise SQLite assigns it. SQL column names are selected only from the fixed allowlist, while values are bound parameters.

An invalid schema value or insert failure rolls back the full replacement. CSV parsing, column/range validation, duplicate handling, and authorization happen in `AssetInventoryCommands` and API request binding. This store does not audit rows itself; the command/API owns the surrounding action policy.
