# `AssetInventoryCommands`

**Source:** [`src/NocIfc.Application/Features/Settings/AssetInventoryCommands.cs`](../../../../../src/NocIfc.Application/Features/Settings/AssetInventoryCommands.cs)

## Purpose

Parses administrator-provided software and hardware CSV replacement imports and reads the current inventories for CSV export (`GetSoftwareNamesAsync`, `GetHardwareAssetsAsync`, the latter as column-name → value rows using the importable columns).

## Validation and side effects

Both imports use `CsvRecordParser`; malformed CSV returns an unsuccessful result rather than partial persistence. Software requires a `name` header and non-empty names. Hardware requires `ip_address`, ignores unsupported columns, parses configured integer/double/date columns invariantly, rejects invalid rows with row numbers, and only then calls the replacement store. SQL persistence and transactional replacement are delegated to `IAssetInventoryStore`.
