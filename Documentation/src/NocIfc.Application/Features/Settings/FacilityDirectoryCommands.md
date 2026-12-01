# `FacilityDirectoryCommands`

**Source:** [`src/NocIfc.Application/Features/Settings/FacilityDirectoryCommands.cs`](../../../../../src/NocIfc.Application/Features/Settings/FacilityDirectoryCommands.cs)

## Purpose

Provides user-scoped monitored locations plus administrator site/contact operations.

## Behavior

`GetLocationsAsync` returns all locations to administrators and filters other users by allowed site types. Admin reads are separate. Contact replacement caps a site at 50 rows, normalizes optional name/phone/email values, removes empty rows, and delegates persistence. Imports accept only `add`, `upsert`, or `replace`; same-name contact preservation is implemented by the SQLite store.
