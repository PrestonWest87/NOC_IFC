# `SiteTypeQueries`

**Source:** [`src/NocIfc.Application/Features/Identity/SiteTypeQueries.cs`](../../../../../src/NocIfc.Application/Features/Identity/SiteTypeQueries.cs)

## Purpose

Builds the valid site-type catalog used by permission validation and administrator grants.

## Behavior

`ExecuteAsync` prepends the seven stable default types, appends database-observed types, removes empty/duplicate values with ordinal comparison, and preserves first-seen order. It reads through `ISiteTypeDirectory` and does not change role grants itself.
