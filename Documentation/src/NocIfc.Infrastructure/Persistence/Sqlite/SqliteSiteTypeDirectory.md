# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteSiteTypeDirectory.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteSiteTypeDirectory.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteSiteTypeDirectory.cs)

## Contract

Implements `ISiteTypeDirectory.GetDatabaseSiteTypesAsync` by returning distinct non-null, non-empty `monitored_locations.loc_type` values. It intentionally does not sort, normalize case, or add built-in defaults; [`SiteTypeQueries`](../../../NocIfc.Application/Features/Identity/SiteTypeQueries.md) owns the merged canonical result and ordering used by role editing and administrator grants.
