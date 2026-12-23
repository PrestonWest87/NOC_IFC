# Module: `web/src/utils/routeConfig.ts`

Defines the protected pages: route, backend page-permission key, stable branding module/group keys, fallback navigation icon, and lazy module loader. Branding values can relabel/re-icon the shell without changing permission IDs or route identity.

## `NAV_GROUPS` / `PAGE_ROUTES`

`NAV_GROUPS` lists the pages in navigation order under three groups; `PAGE_ROUTES` is the flattened list. `App.tsx` builds its lazy routes from `PAGE_ROUTES`, and `Layout` calls a route's `load()` on link hover/focus to preload its chunk.

| Group | Route | Permission | Icon |
|---|---|---|---|
| Situational awareness | `/` | `Global Dashboards` | `LayoutDashboard` |
| | `/threat-telemetry` | `Threat Telemetry` | `Globe` |
| | `/regional-grid` | `Regional Grid` | `Map` |
| | `/resources` | `Resource Allocation` | `Boxes` |
| Operations | `/threat-hunting` | `Threat Hunting & IOCs` | `ShieldCheck` |
| | `/aiops-rca` | `AIOps RCA` | `Radio` |
| | `/fiber-incidents` | `Fiber Incident Console` | `Cable` |
| | `/shift-logbook` | `Shift Logbook` | `BookOpen` |
| | `/reporting` | `Reporting & Briefings` | `FileText` |
| | `/operational-email` | `Operational Email` | `Mail` |
| Analysis & administration | `/keyword-analysis` | `Keyword Analysis` | `ChartLine` |
| | `/admin` | `Settings & Admin` (label **Administration**; shown only when `canOpenAdmin`) | `Settings` |

A route may set `label` (navigation and header text, when it differs from the permission key) and `visible(user)` (an extra navigation condition beyond the page grant).

`homePath(user)` selects the first page with a grant that also passes its optional visibility check; if none is available, it returns `/account`. The top-left favicon home link uses this helper.

## `ACCOUNT_PATH` / `ROUTE_TITLES`

`ACCOUNT_PATH` is `/account`, the personal Account settings page; it is not a permission-gated page and is reached from the sidebar user card. `ROUTE_TITLES` maps each route (including `/account` and the dev-only `/ui-kit`) to its header title.

## `PAGE_PERMISSION_MAP` / `PAGE_ROUTE_MAP`

Path → permission and permission → path lookups derived from `PAGE_ROUTES`. Sign-in and the status pages' **Go to …** button use `homePath`.

Routes keep page labels (also used for titles and audit records); `hasPagePermission` maps them to page IDs through `PAGE_PERMISSION_IDS` in `permissions.ts`. `homePath(user)` returns the first route whose page permission the user holds, in navigation order, or `/account` when none.
