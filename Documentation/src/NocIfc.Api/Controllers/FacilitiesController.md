# `NocIfc.Api/Controllers/FacilitiesController.cs`

**Source:** [`src/NocIfc.Api/Controllers/FacilitiesController.cs`](../../../../src/NocIfc.Api/Controllers/FacilitiesController.cs)

## Two route groups in one file

### `FacilitiesController` — `/api/v1/settings`

Class requires Settings & Admin page. `GET /facilities` additionally requires `tab.admin.facilities` or `resources.settings.manage` (Administration -> Resource Allocation picks the home base from it); it passes the authenticated user to `FacilityDirectoryCommands.GetLocationsAsync`, which filters sites by the user's allowed site types, then maps to `MonitoredLocationResponse`.

### `FacilitiesAdminController` — `/api/v1/admin`

Every action requires `settings.facilities.manage`:

- `GET /location` returns full administrator facility rows.
- `GET /location/{locationId}/contacts` returns contact rows or 404 for missing site.
- `PUT /location/{locationId}/contacts` validates/replaces ordered contacts; invalid contacts return 422.
- `PUT /location?remove={id}&remove={id}` saves the editor in one transaction. Rows with an `id` are updated. Rows without an `id` are added; each new row needs a name, latitude, and longitude. For every `remove` ID, the API returns its equipment and technicians to the home base, then deletes the site, its contacts, and its status. Validation errors and duplicate names return 400.
- `POST /location/import?mode=add|upsert|replace` imports a site list and returns count/mode; an invalid mode, coordinate, or priority returns 400 and nothing is imported. In `replace`, equipment and techs at removed sites return to the Resource Allocation home base, audited under the calling administrator.

Contact validation and preservation-on-same-name replace imports are in the feature command/store. Automatic ONPAGE uses these site contacts as reference text, not recipients. The admin path is explicitly administrator-only rather than relying on a tab grant. See [Facilities API](../../../reference/API.md) and [site-contact operations](../../../reference/WORKSPACE_BEHAVIOR.md).
