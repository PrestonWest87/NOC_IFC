# `FacilityDirectoryCommands`

**Source:** [`src/NocIfc.Application/Features/Settings/FacilityDirectoryCommands.cs`](../../../../../src/NocIfc.Application/Features/Settings/FacilityDirectoryCommands.cs)

## Purpose

Provides user-scoped monitored locations plus administrator site/contact operations.

## Behavior

`GetLocationsAsync` returns all locations to administrators and filters other users by allowed site types. Admin reads are separate. Contact replacement caps a site at 50 rows, normalizes optional name/phone/email values, removes empty rows, and delegates persistence. Imports accept only `add`, `upsert`, or `replace`; same-name contact preservation is implemented by the SQLite store.

Both imports and editor saves run `LocationRules.Validate` on every row before anything is written, so one bad row rejects the whole request with `ArgumentException` (400) naming the row:

- latitude must be −90…90 and longitude −180…180 (NaN rejected); blank coordinates pass;
- a non-blank priority must start with `P1`–`P5` not followed by another digit. The rest stays free text because existing data mixes `P3`, `P3-Moderate`, and `P3 - MODERATE`.

`UpdateLocationsAsync(rows, removeIds, actor)` additionally requires a name, latitude, and longitude on new rows (no `Id`), then passes removals and the acting administrator to the store for one transaction.
