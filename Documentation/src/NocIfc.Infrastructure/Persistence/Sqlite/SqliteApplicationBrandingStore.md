# `SqliteApplicationBrandingStore`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteApplicationBrandingStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteApplicationBrandingStore.cs)

Implements [`IApplicationBrandingStore`](../../../NocIfc.Application/Abstractions/Settings/IApplicationBrandingStore.md) using the first `system_config` row. It serializes the complete branding record as JSON in `branding_settings_json`; a missing/NULL value returns null so the command can supply defaults.

Writes update the JSON plus the existing `updated_at_utc` and `updated_by` metadata. If the singleton row is absent, the store initializes it through `SqliteApplicationSettingsStore.InsertDefaultsAsync` and retries the update. Validation belongs to [`BrandingSettingsCommands`](../../../NocIfc.Application/Features/Settings/BrandingSettingsCommands.md).
