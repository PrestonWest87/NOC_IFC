# `SqliteMicrosoftEntraSettingsStore`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteMicrosoftEntraSettingsStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteMicrosoftEntraSettingsStore.cs)

Implements [`IMicrosoftEntraSettingsStore`](../../../NocIfc.Application/Abstractions/Identity/IMicrosoftEntraSettingsStore.md) with the singleton `microsoft_sso_settings` row (`id = 1`). `GetAsync` returns `null` when no database override exists. `SaveAsync` inserts or updates the enabled state, tenant ID, client ID, client secret, callback URI, and UTC update timestamp. `ResetAsync` deletes the row so the API uses environment settings.

Commands pass validated values and parameters are bound through SQLite parameters. The database-managed client secret is stored in the shared SQLite database and is not field-encrypted. Restrict access to the data volume and use encrypted IFC backups. See [Database Schema](../../../../reference/DATABASE_SCHEMA.md) and [`MicrosoftEntraSettingsCommands`](../../../NocIfc.Application/Features/Identity/MicrosoftEntraSettingsCommands.md).
