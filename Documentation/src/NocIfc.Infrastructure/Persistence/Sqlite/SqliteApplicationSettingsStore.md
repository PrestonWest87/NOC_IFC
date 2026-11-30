# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteApplicationSettingsStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteApplicationSettingsStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteApplicationSettingsStore.cs)

## Settings projection

Implements `IApplicationSettingsStore` over the first `system_config` row. `GetAsync` returns the public URL, tech-stack context, monitored ASNs, and failed-login alert controls; absent rows return `null`, while nullable stored fields use the same defaults as the settings command (`threshold=5`, `window=5`). `ActiveEmailProfileIsReadyAsync` checks the selected sender profile before the application enables failed-login alerts: SMTP requires enabled/server/sender; Gmail requires enabled username/client ID/client secret/refresh token and an effective sender. Unknown provider or no row returns false.

## Partial updates and initialization

`SaveAsync` updates only non-null fields supplied in `GlobalApplicationSettingsUpdate`; `null` means “not provided”, not “clear this column”. If the row does not exist, `InsertDefaultsAsync` creates the full default system-config row and applies provided values/defaults. Initialization defaults preserve the selected provider compatibility and seed the starting monitored-ASN/tech-stack values.

This store does not authorize or validate input lengths/ranges; `ApplicationSettingsCommands` validates, audits, and controls provided-field semantics. The failed-login alerting store and integration readers consume the same persisted fields.
