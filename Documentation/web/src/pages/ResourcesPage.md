# Page: Resource Allocation

**Source:** [`web/src/pages/ResourcesPage.tsx`](../../../../web/src/pages/ResourcesPage.tsx) and [`web/src/pages/resources/`](../../../../web/src/pages/resources/)
**Route:** `#/resources`
**Permission:** `Resource Allocation` and a `tab.resources.*` tab (viewing); `resources.allocate` or `resources.manage` (allocation board changes); `resources.manage` (record edits); `reports.generate` (readiness brief generation)

## Frame

`PageShell` with URL-backed tabs (`?tab=<id>`, via `useTabParam`) and the read-only home base at the right of the tab row. Each tab needs its `tab.resources.*` grant; administrators see every tab. With no granted tabs, an empty state asks the user to request access. Sites, equipment, techs, and equipment types load only when the user has a tab other than the readiness brief (the server refuses them otherwise). Actions follow the grants above, and the server enforces the same rules.

| Tab id | Label | Component | Grant |
|---|---|---|---|
| `board` | Allocation board | `resources/BoardTab.tsx` | `tab.resources.board` |
| `brief` | Readiness brief | `resources/BriefTab.tsx` | `tab.resources.brief` |
| `equipment` | Equipment | `resources/RecordsTabs.tsx` (`EquipmentTab`) | `tab.resources.equipment` |
| `personnel` | Personnel | `resources/RecordsTabs.tsx` (`PersonnelTab`) | `tab.resources.personnel` |

## Data (`resources/resources.ts`)

`useResourceData()` loads `GET /resources/home-base` and `GET /resources/equipment-categories` (`categories` in list order and `categoryLabels` by key, used by every type picker, filter, label, and breakdown), plus `GET /resources/sites`, `GET /resources/equipment`, and `GET /resources/personnel`, which poll every 30 seconds. Only fiber sites (location type containing "fiber") come back from `/resources/sites`, so the map and every site picker list fiber sites only. Each site's `status` comes from the server: the more severe of `manual_status` (an allocator's) and `equipment_status` (derived from the equipment there), with the allocator's `status_note`. `SITE_STATUS` gives a status its label, map color, and badge tone, `byUrgency` orders by status, and `useSetSiteStatus()` sends a status and comment through `PUT /resources/sites/{id}/status`.

The page keeps no copy of the Resource Allocation rules. `useResourceRules()` loads `GET /resources/rules` once (status/location rules, scores, degrading statuses, comment length); `statusAllowed()` and `scoreLabel()` read it. The page header's circled question mark (shown when a board or record tab is visible, since the route needs one) opens `RulesDialog` in `resources/RulesDialog.tsx`, which renders those rules as the site-status rules, an equipment status/location/score table, and the site and tech score tables. `useReadiness(data)` loads `GET /resources/readiness`; its query key includes the newest fetch time of sites, equipment, and techs, so the scores refetch whenever those do. The file also holds category labels and `useAssign()`, which sends allocation or equipment-status changes to the `/assignment` routes one record at a time and refreshes equipment, personnel, and sites afterwards. The calls are not atomic; a mid-batch failure is reported as a toast and leaves earlier changes in place.

## Allocation board

**Preparedness.** Four figures from `GET /resources/readiness`, scored on the server by `ResourceRules` (see [`ResourceReadiness`](../../../src/NocIfc.Application/Features/Resources/ResourceReadiness.md)). Each card is a button that opens its breakdown:

| Figure | Value | Detail |
|---|---|---|
| Deployable readiness | `deployable`: counted movable equipment and every tech, off duty included; green ≥ 60%, orange ≥ 30%, red below | equipment and weighted tech percentages |
| Overall site readiness | `site`: every fiber site's status and every permanent install; same thresholds | site and equipment-status percentages |
| Equipment ready | `equipment` points / total | deployed, in-maintenance, failed, and unavailable counts |
| Tech readiness | `personnel`; same thresholds | counts by status |

There is no single combined score across Deployable and Overall site readiness. Permanent installs count only toward Overall site readiness.

`ReadinessDialog` takes the card that opened it. **Deployable** and **Overall site readiness** show their score and each category's score, points, and share of the group's items, then those category sections. The site-readiness breakdown labels its categories **Site status** and **Equipment status**. Equipment status counts permanent installs only; movable equipment remains part of Deployable readiness. The other two cards show only their own section. A section has a progress bar and a table of status counts with what each status scores (from the rules; a status with no score shows "Not counted"), plus:

- **Equipment:** movable items only. Ready counts for every equipment type in admin list order (including types with no items) and how many sites deployed equipment is at. Opened from its own card, it lists every movable item that is not ready, with its status and location.
- **Equipment status:** permanent installs only, in `install_statuses` order. Lists every install that is not ready, with status and site.
- **Techs:** opened from its own card, every tech with status and site, ordered Available, En route, Committed, then Off duty.
- **Site status:** down and degraded fiber sites, most urgent first, with the allocator's comment when they set the site down or degraded, marking any with no resources assigned.

Dialog descriptions name the degrading and uncounted statuses from the rules rather than restating them.

**Map.** `ConusMap` opens on Arkansas (zoom 6.7) beside the roster, with the shared local primary-highway and secondary-route overlay for Arkansas. The `resource-sites` layer colors each fiber site by its single current status (red, yellow, or green; degraded/down sites draw larger). `resource-assigned` adds an orange ring at sites with movable assignments. Hovering shows the status, any allocator comment, techs, permanent installs, and onsite equipment with each item's status. Clicking a site opens the site dialog. A legend sits in the lower left.

**Roster.** Beside the map, the same height, for everyone: **Techs** (every tech with a status badge and location, including Remote techs who are not assigned to a fiber-site marker; available first, off-duty dimmed; the header counts available and on-duty techs; with Allocate or Manage Resources the badge is a menu (`TechStatusMenu`) that sets any status through `PUT /resources/personnel/{id}/assignment`, keeping the tech's current `site_kind`/`site_id`), **Ready equipment** (movable, with category and location), and **Deployed equipment** (movable, with location). With Allocate or Manage Resources, clicking a Ready or Deployed equipment row opens `EquipmentAssignRow` with on-duty techs; selecting one sends `PUT /resources/equipment/{id}/assignment`, sets the item to `DEPLOYED` at `TECH`, and lets it follow the tech's site. If the item is already at `TECH`, **Unassign** sends the same route to leave it at the tech's fiber site or return it `READY` to the home base when the tech is not at a monitored site. Each section scrolls on its own.

**Active assignments.** A card per fiber site, most urgent first, shows the site's status and lists its techs and non-permanent equipment; equipment carried by a tech counts at that tech's site. The site name opens the site dialog, where allocators can dispatch techs and equipment to that site. Each row shows the name, a status badge, a note (what a tech carries, who carries an item, or "Awaiting pickup"), the tech's email and phone as the row tooltip, and a **⋯** menu (`RowMenu`, a Headless UI `Menu`: arrow keys move through actions; Escape, an outside click, or a choice closes it). With Allocate or Manage Resources, the equipment menu also lets the operator change its status without changing its location. Cards for good sites get a green border: the site is good but resources are still there. Actions (allocators only), each sent through the `/assignment` routes:

| Action | Changes |
|---|---|
| Arrived (en-route tech) | tech → `COMMITTED` at the site |
| Heading back · leave equipment | carried items → `DEPLOYED` at `SITE` ("Left at <site> by <tech>"), then tech → `AVAILABLE`; location stays unchanged |
| Heading back · take equipment / Heading back | tech → `AVAILABLE`; carried items and site location stay unchanged |
| Back at base | carried items → `READY` at `CAMPUS`, tech remains `AVAILABLE` and moves to `CAMPUS` |
| Clear site | each tech not already available → `AVAILABLE`; equipment left at the site stays deployed ("Awaiting pickup" until someone collects it) |
| Leave at site (carried item) | item → `DEPLOYED` at `SITE` |
| Pick up with… (item at site) | item → `DEPLOYED` with the chosen tech at the site |
| Return to base | item → `READY` at `CAMPUS` ("Returned to <home> from <site>") |
| Set equipment status | item status changes while its current site/tech location is retained; available statuses follow the server's location rules |

Returned equipment comes back `READY`; whether it should go to `MAINTENANCE` for a check is an open decision. Results show as toasts.

**Site dialog.** `SiteStatusPicker` shows the site's status, and when `equipment_status` is not good, which items keep it degraded (items whose status is in the rules' degrading lists) with each item's status description. Allocators get a form: three buttons (Site down, Site degraded, Site good) that select the status the site shows, an optional **Comment**, and **Save status**, enabled once either changes. Buttons milder than `equipment_status` are disabled, so while equipment holds the site **Clear allocator status** appears instead when an allocator's status is set; it saves `GOOD` with no comment. The picker is keyed on the site's status, allocator status, comment, and update time, so it resets whenever the server's values change (an equipment change, a poll, or a save) while the dialog is open. Viewers see the badge and comment. **Resources here** lists techs, movable equipment, and permanent installs. Equipment rows show status menus for authorized allocators; status changes preserve location and use the audited assignment endpoint. Equipment changes never clear an allocator's status. Allocators also get **Clear site** (when techs are present) and an **Allocate to this site** section: `AllocateForm` is locked to this site and omits the site picker. A successful allocation there closes the dialog; a failed one leaves it open with the error toast. The dialog widens to `lg` for allocators.

## Readiness brief

`resources/BriefTab.tsx` loads `GET /resources/readiness-brief` (query key `resources-readiness-brief`) and renders the shared dashboard `BriefPanel` with kind `readiness`. Holders of `reports.generate` get **Regenerate**, which starts `POST /resources/readiness-brief/generate` and polls the status every 2 seconds with a progress bar. The generation ID is kept in sessionStorage (`readiness_brief_gen_id`), so polling resumes after navigating away. On completion the brief query is refetched; a failure shows the error and keeps the previous brief. The brief renders as Markdown with its generation time in Central. There is no broadcast.

## Equipment and Personnel

Each tab has a search box, filters (equipment by status, category, and location kind; personnel by status and home base, monitored site, or Remote), a shown/total count and a table. Equipment rows show name (with "installed" for permanent installs), category, a status badge with the status description, the server-resolved `location.label`, and the last change time in America/Chicago with the editor. Personnel rows show name, email (a `mailto:` link), phone (a `tel:` link), status, location, the equipment the tech carries, and the last change.

With `resources.manage` (`system.admin` holders have every permission), **Add** and per-row edit and delete controls appear. The editors are `EquipmentDialog` and `PersonnelDialog` in `resources/RecordDialogs.tsx`; each creates (no ID) or updates the record, refreshes affected lists, toasts, and closes. The equipment editor switches its location input with the chosen kind: a site picker (with a "Permanently installed at this site" checkbox), a tech picker (listing each tech's current location), or a custodian field. It checks the status against the location with the server's rules (`statusAllowed`), flags a mismatch on the Location field, and does not submit it; until the rules load, the server's 422 is the check. Status description is required except for `READY` equipment. On the board, an equipment item's quick status actions set `READY` directly (clearing the description) and open `StatusReasonDialog` to ask for the reason for any other status. The equipment and tech forms validate fields on save and show field-specific server errors when available; other server messages appear in the dialog. Saving a tech refreshes both lists, because equipment shows its holder's location. The tech editor has separate Email and Phone fields; either one is required, and its location selector includes Remote.

CSV import and export live in Administration → Resource Allocation (see [admin sections](admin/README.md)). Delete confirms in a dialog; for a tech carrying equipment it says how many items return to the home base and that deployed items go into Maintenance.

**Home base.** The `CAMPUS` location kind stands for the home base, shown read-only in the tab row. Holders of `resources.settings.manage` change it in Administration → Resource Allocation (`HomeBasePanel` in `pages/admin/ResourceAllocationSection.tsx`). Location options and filters read "Home base (<name>)". See [Resource Allocation API](../../../API.md).
