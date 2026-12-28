# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteAiopsSitrepActionStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAiopsSitrepActionStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAiopsSitrepActionStore.cs)

## Rolling-summary inputs and persistence

Implements `IAiopsSitrepActionStore`. `GetRollingBriefInputsAsync` returns up to 15 scored HIGH/CRITICAL article titles ordered by score, publication time, and ID, up to 20 currently effective/unexpired active hazards updated since the supplied cutoff, and up to 15 cloud rows updated since that cutoff with planned-maintenance notices excluded. Article, hazard, and cloud source timestamps later than the supplied `nowUtc` are excluded. It does not expose article body content or invoke AI.

`SaveRollingSummaryAsync` ensures a `system_config` row exists using shared defaults, then writes summary and supplied timestamp. The application command calls it only after successful LLM completion; deterministic fallback/status is represented by the application result, not stored by this adapter. Rolling-summary permissions and batching are owned by `AiopsSitrepActionCommands`.
