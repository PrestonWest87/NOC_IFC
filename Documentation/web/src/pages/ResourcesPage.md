# Page: Resource Allocation

**Source:** [`web/src/pages/ResourcesPage.tsx`](../../../../web/src/pages/ResourcesPage.tsx) and [`web/src/pages/resources/`](../../../../web/src/pages/resources/)
**Route:** `#/resources`
**Permission:** `Resource Allocation` (viewing); `Action: Allocate Resources` or `Action: Manage Resources` (allocation board changes); `Action: Manage Resources` (record edits)

## Frame

`PageShell` with URL-backed tabs (`?tab=<id>`, via `useTabParam`) and the read-only home base at the right of the tab row. Everyone with the page grant sees every tab; actions follow the grants above, and the server enforces the same rules.

| Tab id | Label | Component |
|---|---|---|
| `board` | Allocation board | `resources/BoardTab.tsx` |
| `brief` | Readiness brief | `resources/BriefTab.tsx` |
| `equipment` | Equipment | `resources/RecordsTabs.tsx` (`EquipmentTab`) |
| `personnel` | Personnel | `resources/RecordsTabs.tsx` (`PersonnelTab`) |

## Data (`resources/resources.ts`)

`useResourceData()` loads `GET /resources/home-base` and `GET /resources/equipment-categories` (`categories` in list order and `categoryLabels` by key, used by every type picker, filter, label, and breakdown), plus `GET /resources/sites`, `GET /resources/equipment`, and `GET /resources/personnel`, which poll every 30 seconds. Only fiber sites (location type containing "fiber") come back from `/resources/sites`, so the map and every site picker list fiber sites only. Each site has one `status`. A manually saved status overrides equipment rules until a health-relevant equipment status/location change (or a tech movement carrying equipment) recomputes it. Otherwise onsite `FAILED` equipment or a `DEPLOYED` permanent install makes the status `DEGRADED`. Automatic status writes set `status_updated_by` to null. `SITE_STATUS` gives the status its label, map color, and badge tone, `byUrgency` orders by that same status, and `useSetSiteStatus()` sends a manual value through `PUT /resources/sites/{id}/status`. The file also holds category labels, the status/location rules mirrored from the server, and `useAssign()`, which sends allocation or equipment-status changes to the `/assignment` routes one record at a time and refreshes equipment, personnel, and sites afterwards. The calls are not atomic; a mid-batch failure is reported as a toast and leaves earlier changes in place.

## Allocation board

**Preparedness.** Four figures computed client-side. Each card is a button that opens its breakdown:

| Figure | Value | Detail |
|---|---|---|
| Deployable readiness | `readiness().deployable`: points ÷ items over movable equipment except `UNAVAILABLE` (`READY` 1; `DEPLOYED`, `MAINTENANCE`, and `FAILED` 0) and every tech including `OFF_DUTY` (`AVAILABLE` 1, `EN_ROUTE` 0.5, otherwise 0); green ≥ 60%, orange ≥ 30%, red below | equipment and weighted tech percentages |
| Overall site readiness | `readiness().site`: points ÷ items over current site status (`GOOD` 1, `DEGRADED` 0.5, `DOWN` 0) and permanent installs (`READY` 1; all other statuses 0); same thresholds | site and equipment-status percentages |
| Equipment ready | `READY` / movable equipment, excluding `UNAVAILABLE` | deployed, in-maintenance, and failed items score 0; unavailable items are not counted |
| Tech readiness | weighted points ÷ every tech (off duty included): `AVAILABLE` 1, `EN_ROUTE` 0.5, `COMMITTED`/`OFF_DUTY` 0; with the same color thresholds | counts and scores by status |

There is no single combined score across Deployable and Overall site readiness. Movable `FAILED` equipment is counted at 0; `UNAVAILABLE` items stay out of deployable readiness (`counted()` / `UNCOUNTED`). Permanent installs count only toward Overall site readiness; a deployed install is in use, scores 0, and makes an otherwise-good site degraded.

`ReadinessDialog` takes the card that opened it. **Deployable** and **Overall site readiness** show their score and each category's score, points, and share of the group's items, then those category sections. The site-readiness breakdown labels its categories **Site status** and **Equipment status**. Equipment status counts permanent installs only; movable equipment remains part of Deployable readiness. The other two cards show only their own section. A section has a progress bar and a table of status counts with what each status scores, plus:

- **Equipment:** movable items only; `FAILED` scores 0 and `UNAVAILABLE` is marked "Not counted". Ready counts for every equipment type in admin list order (including types with no items) and how many sites deployed equipment is at. Opened from its own card, it lists every movable item that is not ready, with its status and location.
- **Equipment status:** permanent installs only; `READY` scores 100% and `DEPLOYED` (in use), `MAINTENANCE`, and `FAILED` score 0. Lists every install that is not ready, with status and site.
- **Techs:** opened from its own card, every tech with status and site, ordered Available, En route, Committed, then Off duty. Available scores 100%, En route 50%, and Committed and Off duty 0%.
- **Site status:** down and degraded fiber sites, most urgent first, marking any with no resources assigned.

**Map.** `ConusMap` opens on Arkansas (zoom 6.7) beside the roster, with the shared local primary-highway and secondary-route overlay for Arkansas. The `resource-sites` layer colors each fiber site by its single current status (red, yellow, or green; degraded/down sites draw larger). `resource-assigned` adds an orange ring at sites with movable assignments. Hovering shows the status, techs, permanent installs, and onsite equipment with each item's status. Clicking a site opens the site dialog. A legend sits in the lower left.

**Roster.** Beside the map, the same height, for everyone: **Techs** (every tech with a status badge and site, available first, off-duty dimmed; the header counts available and on-duty techs; with Allocate or Manage Resources the badge is a menu (`TechStatusMenu`) that sets any status through `PUT /resources/personnel/{id}/assignment`, keeping the tech's current `site_kind`/`site_id`), **Ready equipment** (movable, with category and location), and **Deployed equipment** (movable, with location). With Allocate or Manage Resources, clicking a Ready or Deployed equipment row opens `EquipmentAssignRow` with on-duty techs; selecting one sends `PUT /resources/equipment/{id}/assignment`, sets the item to `DEPLOYED` at `TECH`, and lets it follow the tech's site. If the item is already at `TECH`, **Unassign** sends the same route to leave it at the tech's fiber site or return it `READY` to the home base when the tech is at `CAMPUS`. Each section scrolls on its own.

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

**Site dialog.** Shows the location type and the site's single status as three buttons (Site down, Site degraded, Site good) for allocators, or a badge for viewers. **Resources here** lists techs, movable equipment, and permanent installs. Equipment rows show status menus for authorized allocators; status changes preserve location, retain the current status description, and use the audited assignment endpoint. Manual status choices persist until a health-relevant equipment or carried-equipment location change recomputes the same status. Allocators also get **Clear site** (when techs are present) and an **Allocate to this site** section: `AllocateForm` is locked to this site and omits the site picker. A successful allocation there closes the dialog; a failed one leaves it open with the error toast. The dialog widens to `lg` for allocators.

## Readiness brief

`resources/BriefTab.tsx` loads `GET /resources/readiness-brief` (query key `resources-readiness-brief`) and renders the shared dashboard `BriefPanel` with kind `readiness`. Allocators (`Action: Allocate Resources` or `Action: Manage Resources`) get **Regenerate**, which starts `POST /resources/readiness-brief/generate` and polls the status every 2 seconds with a progress bar. The generation ID is kept in sessionStorage (`readiness_brief_gen_id`), so polling resumes after navigating away. On completion the brief query is refetched; a failure shows the error and keeps the previous brief. The brief renders as Markdown with its generation time in Central. There is no broadcast.

## Equipment and Personnel

Each tab has a search box, filters (equipment by status, category, and location kind; personnel by status and home base or monitored site), a shown/total count and a table. Equipment rows show name (with "installed" for permanent installs), category, a status badge with the status description, the server-resolved `location.label`, and the last change time in America/Chicago with the editor. Personnel rows show name, email (a `mailto:` link), phone (a `tel:` link), status, site, the equipment the tech carries, and the last change.

With `Action: Manage Resources` (administrators always have it), **Add** and per-row edit and delete controls appear. The editors are `EquipmentDialog` and `PersonnelDialog` in `resources/RecordDialogs.tsx`; each creates (no ID) or updates the record, refreshes the affected lists, toasts, and closes. The equipment editor switches its location input with the chosen kind: a site picker (with a "Permanently installed at this site" checkbox), a tech picker (listing each tech's current site), or a custodian field. It mirrors the server's status/location rules (`READY` anywhere; `DEPLOYED` → site or tech; `MAINTENANCE` → home base, offsite, or a permanent install; `FAILED` anywhere; `UNAVAILABLE` → offsite), flags a mismatch on the Location field, and does not submit it. Status description is required except for `READY` equipment. The equipment and tech forms check their own fields on save (`noValidate`, no browser bubbles) and show each error under its field; a server rejection whose message names a field (for example a bad phone, or `status_description is required.`) is shown on that field, and any other server message appears in the dialog. Saving a tech refreshes both lists, because equipment shows its holder's site. The tech editor has separate Email and Phone fields; either one is required.

CSV import and export live in Administration → Resource Allocation (see [admin sections](admin/README.md)). Delete confirms in a dialog; for a tech carrying equipment it says how many items return to the home base and that deployed items go into Maintenance.

**Home base.** The `CAMPUS` location kind stands for the home base, shown read-only in the tab row. Administrators change it in Administration → Resource Allocation (`HomeBasePanel` in `pages/admin/ResourceAllocationSection.tsx`). Location options and filters read "Home base (<name>)". See [Resource Allocation API](../../../API.md).
