# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteFacilityDirectoryStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFacilityDirectoryStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFacilityDirectoryStore.cs)

## Facility reads and writes

Implements `IFacilityDirectoryStore` for `monitored_locations` and `monitored_location_contacts`. `GetLocationsAsync` (also used by `GetAdminLocationsAsync`) returns all locations in stable ID order with status, maintenance, escalation, and modification metadata. The caller/API applies site-type scoping before exposing rows to ordinary users.

`UpdateLocationsAsync(rows, removeIds, actor)` runs in one transaction: it first deletes each ID in `removeIds` (see *Site removal*), then inserts rows without an ID and updates rows with one. A new row whose trimmed name already exists fails the whole save with `ArgumentException`; type/district/priority default to `General`, `Central`, and `P3-Moderate`. For updates, missing IDs are skipped and each field falls back to the stored value. Empty strings are ignored for name/type/district/priority. Coordinates equal to zero are treated as “not supplied” and do not replace stored coordinates. A null coordinate also keeps the stored value, so the editor cannot clear a coordinate. This is a legacy patch semantics contract, not a way to move a site to latitude/longitude zero.

## Site removal

`DeleteSiteAsync` is shared by the editor's `removeIds` and `replace` imports. It skips IDs that no longer exist.

For each remaining site, it calls `SqliteResourceStore.ReturnSiteReferencesToHomeBaseAsync`. That method returns equipment and technicians to the home base and audits the changes under the acting user. If the deleted site was the home base, the home-base setting is reset.

The method then deletes the site's contacts, Resource Allocation status, and row.

## Site contacts

`GetSiteContactsAsync` returns `null` for a nonexistent location and an ordered list (possibly empty) for an existing location. `ReplaceSiteContactsAsync` deletes and reinserts that site's rows in one transaction, assigning display order from input position and preserving nullable name/phone/email values. Validation, maximum count, email/phone format, permissions, and audit are handled by application/API code.

## CSV import and contact preservation

`ImportLocationsAsync` matches sites by exact name in one transaction and takes the acting user for audit rows. `add` inserts new names only. `upsert` also updates coordinates, type, district, and priority of matching sites, leaving unmentioned sites intact. `replace` upserts the same way and then deletes only the sites whose names are missing from the file, through `DeleteSiteAsync`, so surviving sites keep their IDs, contacts, maintenance state, and Resource Allocation links. A renamed site counts as removed plus added. Rows with empty names or missing coordinates are skipped; type/district/priority default to `General`, `Central`, and `P3-Moderate`. Site inserts initialize risk to `None`, timestamp, and `under_maintenance=0`.

All location/contact mutations are transaction-scoped. [`FacilityDirectoryCommands`](../../../NocIfc.Application/Features/Settings/FacilityDirectoryCommands.md) validates mode, coordinates, and priority before calling this store. See [Facilities operations](../../../../reference/WORKSPACE_BEHAVIOR.md).
