# Page: Resource Allocation

**Source:** `web/src/pages/ResourcesPage.tsx`
**Route:** `#/resources`
**Permission:** `Resource Allocation` (viewing); `Action: Allocate Resources` or `Action: Manage Resources` (allocation board changes); `Action: Manage Resources` (record edits)

`ResourcesPage` renders the header (read-only home base) and two tabs, **Allocation Board** (default) and **Resource Management**. It loads `GET /resources/home-base`, plus `GET /resources/sites`, `GET /resources/equipment`, and `GET /resources/personnel`, which poll every 30 seconds. The tabs share these query keys. A failed load shows one alert with Retry. Only fiber sites (location type containing "fiber") come back from `/resources/sites`, so the map and every site picker list fiber sites only.

## Allocation Board (`AllocationBoard`)

**Layout.** A 600 px row splits evenly between the map and three stacked panels: Deployed Equipment (`DEPLOYED`), Ready Equipment (`READY`, excluding permanent installs), and Personnel Status. The full-width Resource Assignment form (allocators only) sits below.

**Map.** `ConusMap` opens on Arkansas (zoom 6.7). The `resource-sites` layer colors each fiber site with the AIOps Active Board palette (`SITE_STATUS`: up, down, needs_response (Needs Field Response), ticketed (Ticket Sent)), with a blue outline under maintenance. The `resource-assigned` layer adds an orange ring at sites with assignments, and `resource-target` adds a cyan ring at the selected site. The plain-text tooltip lists status, alert count, maintenance, and the techs and equipment there. For allocators, clicking a site selects it as the target. A legend shows the colors and the fiber-site count.

**Resource Assignment form.** Pick a fiber site, tick techs (anyone not `OFF_DUTY`) and Ready equipment (each list has its own search box, matching name, status/category, location, or contact; hidden selections stay checked), choose the transport ("Delivered directly to the site" or "Carried by <selected tech>"), and add an optional note (default `Allocated to <site>`), then press **Allocate**. Submitting calls the `/assignment` routes one record at a time: techs first (`EN_ROUTE` at the site), then equipment (`DEPLOYED` at the site, or at `TECH` with the carrier). The calls are not atomic; a mid-batch failure is reported and leaves earlier changes in place.

## Resource Management (`ManagementTab`)

The **Equipment** and **Personnel** sub-tabs show record counts in their buttons. Site pickers use `/resources/sites`. Users without `Action: Manage Resources` see a read-only note.

**Home base.** The header shows the home base (read-only), which the `CAMPUS` location kind stands for. Administrators change it in Settings → Facilities (`HomeBaseCard` in `SettingsPage.tsx`). Location options and filters read "Home base (<name>)".

**Filtering.** One search box matches name, status description, location label, or contact. Equipment filters by status, category, and location kind. Personnel filters by status and location (home base or monitored site). All filtering is client-side.

**Tables.** Equipment rows show name, category, a status badge with the status description, the server-resolved `location.label` (for example `With Pat Tech (Pine Bluff Sub)` or `Pine Bluff Sub (permanently installed)`), and the last change time in America/Chicago with the editor's username. Personnel rows show name, contact, a status badge, site, the number of equipment items the tech holds (counted from the equipment list), and the last change.

**Editing (`Action: Manage Resources`).** The Add, Edit, and Delete controls render only with that grant (administrators always have it); the server enforces the same rule. The equipment editor switches its location input with the chosen kind: a site picker (with a "Permanently installed at this site" checkbox), a tech picker (listing each tech's current site), or a custodian text field. It mirrors the server's status/location rules (`READY`/`NOT_READY` anywhere; `DEPLOYED` → site or tech; `MAINTENANCE` → home base, offsite, or a permanent install), flags a mismatch inline, and does not submit it. The server remains authoritative, and its 422 message appears in the dialog. Saving a tech refreshes both lists, because equipment shows its holder's site. Delete asks `window.confirm`; for a tech holding equipment, the prompt says how many items will return to the home base and that deployed items become Not ready.

Dialogs are modal (`role="dialog"`, focus moves to the title and returns on close, Escape or a backdrop click closes them). Results use `role="status"`/`role="alert"` announcements. Icon-only buttons carry `aria-label` and `title`. See [Resource Allocation API](../../../API.md).
