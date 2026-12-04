# Page: Resource Management

**Source:** `web/src/pages/ResourcesPage.tsx`
**Route:** `#/resources`
**Permission:** `Resource Management` (viewing); administrator role (changes)

The page has **Equipment** and **Personnel** tabs. Each tab shows its record count in the tab button. React Query loads `GET /resources/equipment`, `GET /resources/personnel`, and `GET /resources/home-base`. Administrators also load `GET /admin/location` (sorted by name) for the site pickers; non-administrators never call it.

**Home base.** The header shows the home base (read-only), which the `CAMPUS` location kind stands for. Administrators change it in Settings → Facilities (`HomeBaseCard` in `SettingsPage.tsx`). Location options and filters read "Home base (<name>)".

**Filtering.** One search box matches name, status description, location label, or contact. Equipment filters by status, category, and location kind. Personnel filters by status and location (home base or monitored site). All filtering is client-side.

**Tables.** Equipment rows show name, category, a status badge with the status description, the server-resolved `location.label` (for example `With Pat Tech (Pine Bluff Sub)` or `Pine Bluff Sub (permanently installed)`), and the last change time in America/Chicago with the administrator's username. Personnel rows show name, contact, a status badge, site, the number of equipment items the tech holds (counted from the equipment list), and the last change.

**Editing (administrators only).** The Add, Edit, and Delete controls render only for administrators; the server enforces the same rule. The equipment editor switches its location input with the chosen kind: a site picker (with a "Permanently installed at this site" checkbox), a tech picker (listing each tech's current site), or a custodian text field. It mirrors the server's status/location rules (`READY`/`NOT_READY` anywhere; `DEPLOYED` → site or tech; `MAINTENANCE` → home base, offsite, or a permanent install), flags a mismatch inline, and does not submit it. The server remains authoritative, and its 422 message appears in the dialog. Saving a tech refreshes both lists, because equipment shows its holder's site. Delete asks `window.confirm`; for a tech holding equipment, the prompt says how many items will return to the home base and that deployed items become Not ready.

Dialogs are modal (`role="dialog"`, focus moves to the title and returns on close, Escape or a backdrop click closes them). Results use `role="status"`/`role="alert"` announcements. Icon-only buttons carry `aria-label` and `title`. See [Resource Management API](../../../API.md).
