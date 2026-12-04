# Module: `web/src/utils/routeConfig.ts`

Defines the protected pages: route, backend page-permission key, navigation icon, navigation group, and lazy module loader.

## `NAV_GROUPS` / `PAGE_ROUTES`

`NAV_GROUPS` lists the pages in navigation order under three groups; `PAGE_ROUTES` is the flattened list. `App.tsx` builds its lazy routes from `PAGE_ROUTES`, and `Layout` calls a route's `load()` on link hover/focus to preload its chunk.

| Group | Route | Permission | Icon |
|---|---|---|---|
| Situational awareness | `/` | `Global Dashboards` | `LayoutDashboard` |
| | `/threat-telemetry` | `Threat Telemetry` | `Globe` |
| | `/regional-grid` | `Regional Grid` | `Map` |
| Operations | `/threat-hunting` | `Threat Hunting & IOCs` | `ShieldCheck` |
| | `/aiops-rca` | `AIOps RCA` | `Radio` |
| | `/shift-logbook` | `Shift Logbook` | `BookOpen` |
| | `/reporting` | `Reporting & Briefings` | `FileText` |
| | `/operational-email` | `Operational Email` | `Mail` |
| Analysis & administration | `/keyword-analysis` | `Keyword Analysis` | `ChartLine` |
| | `/settings` | `Settings & Admin` | `Settings` |

## `PAGE_PERMISSION_MAP` / `PAGE_ROUTE_MAP`

Path → permission and permission → path lookups derived from `PAGE_ROUTES`. The login and registration pages use `PAGE_ROUTE_MAP` to send a user to their first allowed page.

Permission spelling is an integration contract. Change the backend role seed, this module, and Settings role controls together.
