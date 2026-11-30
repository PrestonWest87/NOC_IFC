# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteFacilityDirectoryStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFacilityDirectoryStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFacilityDirectoryStore.cs)

## Facility reads and writes

Implements `IFacilityDirectoryStore` for `monitored_locations` and `monitored_location_contacts`. `GetLocationsAsync` (also used by `GetAdminLocationsAsync`) returns all locations in stable ID order with status, maintenance, escalation, and modification metadata. The caller/API applies site-type scoping before exposing rows to ordinary users.

`UpdateLocationsAsync` performs a multi-row transaction by ID. Missing IDs are skipped; each field falls back to the stored value. Empty strings are ignored for name/type/district/priority. Coordinates equal to zero are treated as “not supplied” and do not replace stored coordinates. This is a legacy patch semantics contract, not a way to move a site to latitude/longitude zero.

## Site contacts

`GetSiteContactsAsync` returns `null` for a nonexistent location and an ordered list (possibly empty) for an existing location. `ReplaceSiteContactsAsync` deletes and reinserts that site's rows in one transaction, assigning display order from input position and preserving nullable name/phone/email values. Validation, maximum count, email/phone format, permissions, and audit are handled by application/API code.

## CSV import and contact preservation

`ImportLocationsAsync` supports `upsert` and `replace`. Upsert updates matching site names and inserts new ones while leaving unmentioned sites intact. Replace first snapshots contacts keyed by exact site name, deletes contacts and locations, imports the new rows, then reattaches old contacts only to imported sites with the same exact name. Contacts for removed/renamed sites are discarded. Rows with empty names or missing coordinates are skipped; type/district/priority default to `General`, `Central`, and `P3-Moderate`. Site inserts initialize risk to `None`, timestamp, and `under_maintenance=0`.

All location/contact mutations are transaction-scoped. The import command validates mode, bounds, coordinates, and fields before calling this store. See [`FacilityDirectoryCommands`](../../../NocIfc.Application/Features/Settings/FacilityDirectoryCommands.md) and [Facilities operations](../../../../USER_GUIDE.md).
