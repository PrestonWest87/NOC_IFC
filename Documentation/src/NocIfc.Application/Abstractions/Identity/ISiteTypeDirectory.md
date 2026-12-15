# `ISiteTypeDirectory`

**Source:** [`src/NocIfc.Application/Abstractions/Identity/ISiteTypeDirectory.cs`](../../../../../src/NocIfc.Application/Abstractions/Identity/ISiteTypeDirectory.cs)

## Purpose

Supplies the current site-type catalog used to normalize administrator grants and compute administrator-wide site access.

## Contract

`GetDatabaseSiteTypesAsync` returns distinct site types from the active database combined with supported defaults. The directory is read-only and does not decide which types a non-administrator may receive.
