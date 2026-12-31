# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteAiopsSitrepActionStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAiopsSitrepActionStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAiopsSitrepActionStore.cs)

## Rolling-summary inputs and persistence

Implements `IAiopsSitrepActionStore`. `GetRollingBriefInputsAsync` returns these bounded inputs:

- up to 15 scored HIGH/CRITICAL article titles, ordered by score, publication time, and ID;
- up to 20 active hazards that are currently effective and unexpired, updated since the supplied cutoff;
- up to 15 cloud rows updated since the cutoff, excluding planned-maintenance notices.

The query excludes article, hazard, and cloud records with source timestamps later than `nowUtc`. It does not return article bodies or invoke AI.

`SaveRollingSummaryAsync` ensures a `system_config` row exists using shared defaults, then writes summary and supplied timestamp. The application command calls it only after successful LLM completion; deterministic fallback/status is represented by the application result, not stored by this adapter. Rolling-summary permissions and batching are owned by `AiopsSitrepActionCommands`.
