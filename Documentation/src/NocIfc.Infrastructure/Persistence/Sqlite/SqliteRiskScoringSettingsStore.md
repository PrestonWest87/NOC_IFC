# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteRiskScoringSettingsStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRiskScoringSettingsStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRiskScoringSettingsStore.cs)

## Contract

Implements `IRiskScoringSettingsStore` for scoring mode, cyber/physical baseline overrides, C/I/L override values, global/internal risk offsets, and system/network countermeasure values in the first `system_config` row. Reads preserve SQL NULL as nullable values and return `null` when the config row is absent.

`UpdateAsync` creates the shared defaults row when none exists, then updates only non-null fields from the supplied aggregate in one transaction. This preserves current columns when their value is absent; the store cannot use `null` to clear an individual override. `RiskScoringCommands` owns which fields are supplied, validation/ranges, authorization, and audit. If every aggregate field is null, the generated update has no assignments; application validation must prevent that empty update.

Database values are not interpreted as risk scores here. Scoring mode selection, baseline computation, manual/hybrid/automatic behavior, and response annotations are in the application feature layer.
