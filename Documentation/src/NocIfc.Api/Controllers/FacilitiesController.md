# `NocIfc.Api/Controllers/FacilitiesController.cs`

**Source:** [`src/NocIfc.Api/Controllers/FacilitiesController.cs`](../../../../src/NocIfc.Api/Controllers/FacilitiesController.cs)

## Two route groups in one file

### `FacilitiesController` — `/api/v1/settings`

Class requires Settings & Admin page. `GET /facilities` additionally requires `Tab: Settings -> Facility Locations`; it passes the authenticated user to `FacilityDirectoryCommands.GetLocationsAsync`, which filters sites by the user's allowed site types, then maps to `MonitoredLocationResponse`.

### `FacilitiesAdminController` — `/api/v1/admin`

Every action has `RequireAdministrator`:

- `GET /location` returns full administrator facility rows.
- `GET /location/{locationId}/contacts` returns contact rows or 404 for missing site.
- `PUT /location/{locationId}/contacts` validates/replaces ordered contacts; invalid contacts return 422.
- `PUT /location` applies location edits; command argument errors return 400.
- `POST /location/import?mode=add|upsert|replace` imports a site list and returns count/mode; invalid input/mode returns 400, and a `replace` that would remove a site referenced by equipment or personnel returns 409 with nothing changed.

Contact validation and preservation-on-same-name replace imports are in the feature command/store. Automatic ONPAGE uses these site contacts as reference text, not recipients. The admin path is explicitly administrator-only rather than relying on a tab grant. See [Facilities API](../../../API.md) and [site-contact operations](../../../USER_GUIDE.md).
