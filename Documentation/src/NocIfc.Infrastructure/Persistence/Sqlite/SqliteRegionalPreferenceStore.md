# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteRegionalPreferenceStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRegionalPreferenceStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRegionalPreferenceStore.cs)

## Contract

Implements `IRegionalPreferenceStore` for `user_weather_prefs`. Reads a user's `alert_type` values in row-ID order; nullable legacy entries are retained in the return list. Replacement deletes only that username's preference rows and inserts the submitted set inside a transaction. The username is bound as a value, not used as a table/column identifier.

The feature command maps the authenticated user to the username and validates allowed alert types before calling this store. Preferences are per user; they do not control centralized NWS polling or global hazard persistence.
