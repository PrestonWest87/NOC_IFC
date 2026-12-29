# Permissions and Authorization

This reference documents role-based access control (RBAC) in the C# runtime. The canonical catalog is [`contracts/permission_catalog.json`](../contracts/permission_catalog.json); `PermissionCatalog` (Application) adapts it, and API startup validates every permission ID used by a route attribute. Backend enforcement is authoritative; frontend checks only control visibility.

## Model

- **Permission**: a catalog entry with a stable `id` (what roles store and code checks, for example `aiops.alerts.acknowledge`) and a `key` (the display label, for example `Action: Acknowledge RCA Alerts`). Labels can be renamed without touching stored data. Kinds: page, tab, and ability (catalog `actions`).
- **Role**: a name, a set of permission IDs (`role_permissions`), and a set of site types (`role_site_types`). A role's name has no authorization meaning.
- **Role assignment**: a user holds zero or more roles (`user_roles`).
- **Effective access**: the union of permission IDs and site types across the user's roles, resolved on every request and WebSocket revalidation (`EffectiveAccess`, built by `SqliteUserSessionResolver`). Changes apply on the next request without signing in again.
- **Full administrative access**: the `system.admin` permission. Holders receive every catalog permission and every site type. The built-in `admin` role always holds it (the seeder re-adds it on startup).
- **Last-administrator floor**: a role edit, role reassignment, or deactivation that would leave no active user holding `system.admin` is rejected with 409 `{"code": "last_administrator"}`.

Users with no roles can sign in and open only Account settings (`/account`).

## Pages

A page permission opens the page and its read-only content. State-changing operations each require an ability.

| ID | Label | Route | Scope |
|---|---|---|---|
| `page.dashboards` | Global Dashboards | `/` | Operational and risk dashboards. |
| `page.threat-telemetry` | Threat Telemetry | `/threat-telemetry` | RSS, vulnerabilities, cloud outages, and crime. |
| `page.regional-grid` | Regional Grid | `/regional-grid` | Geospatial site and hazard information. |
| `page.threat-hunting` | Threat Hunting & IOCs | `/threat-hunting` | IOC search, pivots, and Elastic events. |
| `page.aiops-rca` | AIOps RCA | `/aiops-rca` | Operational alerts, correlation, and RCA. |
| `page.shift-logbook` | Shift Logbook | `/shift-logbook` | Shift notes and handoff history. |
| `page.reporting` | Reporting & Briefings | `/reporting` | Reports, briefings, and shared reports. |
| `page.operational-email` | Operational Email | `/operational-email` | Compose, send, schedule, and review operational email. |
| `page.resources` | Resource Allocation | `/resources` | Allocation board and equipment/field technician tracking. |
| `page.fiber-incidents` | Fiber Incident Console | `/fiber-incidents` | Coordinate fiber outages, restoration, and incident history. |
| `page.admin` | Settings & Admin | `/admin` | Application administration, user access, and audit history. |
| `page.keyword-analysis` | Keyword Analysis | `/keyword-analysis` | Scoring and keyword analytics. |

The Administration page appears in navigation only with at least one `tab.admin.*` permission (or `resources.settings.manage`).

## Tabs

| Workspace | ID | Label | UI tab value |
|---|---|---|---|
| Dashboards | `tab.dashboards.operational` | Tab: Dashboards -> Operational | `0` |
| Dashboards | `tab.dashboards.infrastructure` | Tab: Dashboards -> Infrastructure | `4` |
| Dashboards | `tab.dashboards.global-risk` | Tab: Dashboards -> Global Risk | `1` |
| Dashboards | `tab.dashboards.internal-risk` | Tab: Dashboards -> Internal Risk | `2` |
| Dashboards | `tab.dashboards.unified-brief` | Tab: Dashboards -> Unified Brief | `3` |
| Threat Telemetry | `tab.threat-telemetry.rss` | Tab: Threat Telemetry -> RSS Triage | `0` |
| Threat Telemetry | `tab.threat-telemetry.cisa-kev` | Tab: Threat Telemetry -> CISA KEV | `1` |
| Threat Telemetry | `tab.threat-telemetry.cloud` | Tab: Threat Telemetry -> Cloud Services | `2` |
| Threat Telemetry | `tab.threat-telemetry.crime` | Tab: Threat Telemetry -> Perimeter Crime | `3` |
| Regional Grid | `tab.regional-grid.geospatial` | Tab: Regional Grid -> Geospatial Map | `geospatial` |
| Regional Grid | `tab.regional-grid.executive` | Tab: Regional Grid -> Executive Dash | `executive` |
| Regional Grid | `tab.regional-grid.hazard` | Tab: Regional Grid -> Hazard Analytics | `hazard` |
| Regional Grid | `tab.regional-grid.matrix` | Tab: Regional Grid -> Location Matrix | `matrix` |
| Regional Grid | `tab.regional-grid.alerts` | Tab: Regional Grid -> Weather Alerts Log | `alerts` |
| Regional Grid | `tab.regional-grid.atmos` | Tab: Regional Grid -> Atmos Weather | `atmos` |
| Threat Hunting | `tab.threat-hunting.ioc` | Tab: Threat Hunting -> Global IOC Matrix | `ioc` |
| Threat Hunting | `tab.threat-hunting.hunt` | Tab: Threat Hunting -> Deep Hunt Builder | `hunt` |
| Threat Hunting | `tab.threat-hunting.siem` | Tab: Reporting -> Elastic SIEM Report | `siem` |
| AIOps RCA | `tab.aiops-rca.board` | Tab: AIOps RCA -> Active Board | `0` |
| AIOps RCA | `tab.aiops-rca.predictive` | Tab: AIOps RCA -> Predictive Analytics | `1` |
| AIOps RCA | `tab.aiops-rca.correlation` | Tab: AIOps RCA -> Global Correlation | `2` |
| Shift Logbook | `tab.shift-logbook.active` | Tab: Shift Log -> Active Shift | `active` |
| Shift Logbook | `tab.shift-logbook.history` | Tab: Shift Log -> History | `history` |
| Reporting | `tab.reporting.daily-fusion` | Tab: Reporting -> Daily Fusion | `0` |
| Reporting | `tab.reporting.builder` | Tab: Reporting -> Report Builder | `1` |
| Reporting | `tab.reporting.library` | Tab: Reporting -> Shared Library | `2` |
| Resource Allocation | `tab.resources.board` | Tab: Resource Allocation -> Allocation Board | `board` |
| Resource Allocation | `tab.resources.brief` | Tab: Resource Allocation -> Readiness Brief | `brief` |
| Resource Allocation | `tab.resources.equipment` | Tab: Resource Allocation -> Equipment | `equipment` |
| Resource Allocation | `tab.resources.personnel` | Tab: Resource Allocation -> Personnel | `personnel` |
| Administration | `tab.admin.facilities` | Tab: Settings -> Facility Locations | `facilities` |
| Administration | `tab.admin.email-contacts` | Tab: Settings -> Email Contacts | `email-contacts` |
| Administration | `tab.admin.network-orders` | Tab: Settings -> Network Orders & Circuits | `network-orders` |
| Administration | `tab.admin.assets` | Tab: Settings -> Internal Assets | `assets` |
| Administration | `tab.admin.rss` | Tab: Settings -> RSS Sources | `rss` |
| Administration | `tab.admin.ai-smtp` | Tab: Settings -> AI & SMTP | `ai-smtp` |
| Administration | `tab.admin.application` | Tab: Settings -> Application Settings | `application` |
| Administration | `tab.admin.users` | Tab: Settings -> Users & Roles | `users` |
| Administration | `tab.admin.audit-log` | Tab: Settings -> Audit Log | `audit-log` |
| Administration | `tab.admin.backup` | Tab: Settings -> Backup & Restore | `backup` |
| Administration | `tab.admin.danger` | Tab: Settings -> Danger Zone | `danger` |

Operational Email's Template defaults and Signatures tabs and the Administration Resource Allocation section are not catalog tabs; they open with `email.templates.manage` and `resources.settings.manage`.

## Abilities

| ID | Label | Group | Purpose |
|---|---|---|---|
| `threat.articles.pin` | Action: Pin Articles | Threat Telemetry | Pin and unpin articles. |
| `threat.articles.boost` | Action: Boost Threat Score | Threat Telemetry | Manually change an article score. |
| `data.sync` | Action: Manually Sync Data | Data Operations | Manually trigger external data synchronization. |
| `reports.generate` | Action: Generate Reports | Reports and AI | Generate or regenerate operational reports and briefs. |
| `risk.snapshot.generate` | Action: Generate Risk Snapshot | Risk Operations | Run the internal asset-risk calculation. |
| `aiops.rca.run` | Action: Run RCA Analysis | AIOps RCA | Run root-cause analysis and correlation. |
| `aiops.data.clear` | Action: Clear AIOps Data | AIOps RCA | Delete timeline events or active alert data. |
| `reports.dispatch` | Action: Dispatch Exec Report | Reports and Email | Send or broadcast executive and generated reports. |
| `reports.library.manage` | Action: Manage Report Library | Reports and Email | Save reports to the shared library and delete library reports. |
| `reports.infrastructure.import` | Action: Manage Infrastructure Data | Reports and Email | Import the SolarWinds stability report and the Helix change calendar, and add or delete Intrusive MOPs, on the Global Dashboards Infrastructure tab. |
| `email.send` | Action: Send Email | Reports and Email | Send an arbitrary operational email. |
| `logbook.entries.submit` | Action: Submit Shift Log | Shift Logbook | Create, edit, or delete shift-log entries. |
| `logbook.entries.manage` | Action: Manage Shift Logs | Shift Logbook | Edit or delete entries created by other users. |
| `logbook.roles.all` | Action: View All Shift Log Roles | Shift Logbook | Read, summarize, and post shift-log entries for every role, not only your own. |
| `aiops.tickets.dispatch` | Action: Dispatch RCA Tickets | AIOps RCA | Investigate, dispatch, and send RCA tickets. |
| `aiops.alerts.acknowledge` | Action: Acknowledge RCA Alerts | AIOps RCA | Acknowledge or resolve RCA alerts. |
| `aiops.maintenance.manage` | Action: Manage Site Maintenance | AIOps RCA | Change site maintenance status and ETR. |
| `resources.allocate` | Action: Allocate Resources | Resource Allocation | Assign equipment and technicians to sites and change their status. |
| `resources.manage` | Action: Manage Resources | Resource Allocation | Add, edit, and delete equipment and technician records. |
| `fiber.incidents.create` | Action: Create Fiber Incidents | Fiber Incident Console | Open an incident and record its initial route and contacts. |
| `fiber.incidents.manage` | Action: Manage Fiber Incidents | Fiber Incident Console | Coordinate crews, update incidents, and record fiber restoration. |
| `fiber.incidents.communications.send` | Action: Send Fiber Incident Updates | Fiber Incident Console | Prepare, review, and send company-scoped incident updates. |
| `fiber.incidents.close` | Action: Close Fiber Incidents | Fiber Incident Console | Close incidents and retry closure artifact generation. |
| `risk.scoring.manage` | Action: Adjust Risk Scoring Overrides | Application Settings | Change scoring modes, baselines, overrides, and risk offsets. |
| `settings.scheduler.manage` | Action: Manage Scheduler Settings | Application Settings | Change validated scheduler timing settings. |
| `settings.application.manage` | Action: Manage Application Settings | Application Settings | Change global defaults, alert destinations, and external integration settings. |
| `identity.users.manage` | Action: Manage Users | Users and Recovery | Create and manage individual and display accounts. |
| `identity.roles.delete` | Action: Delete Roles | Users and Recovery | Delete custom roles that have no assigned users or pending invitations. |
| `identity.roles.manage` | Action: Manage Roles | Users and Recovery | Create roles and edit permission grants. |
| `identity.recovery.review` | Action: Review Account Recovery Requests | Users and Recovery | Approve or deny password-reset requests. |
| `identity.recovery-email.approve` | Action: Approve Recovery Email Changes | Users and Recovery | Approve or deny recovery-email changes. |
| `system.admin` | System: Full Administrative Access | System | Every permission and every site type, including granting full administrative access. |
| `email.operational.send` | Action: Send Operational Email | Operational Email | Send operational email and linked follow-ups. |
| `email.operational.schedule` | Action: Schedule Operational Email | Operational Email | Schedule and cancel scheduled operational email. |
| `email.templates.manage` | Admin: Manage Email Template Defaults & Signatures | Administration | Edit shared Operational Email template defaults and signatures. |
| `settings.facilities.manage` | Admin: Manage Facility Locations | Administration | Replace and edit facility locations and site contacts. |
| `settings.email-contacts.manage` | Admin: Manage Email Contacts | Administration | Replace Fiber and ONPAGE email contact directories. |
| `settings.network-orders.manage` | Admin: Manage Network Orders & Circuits | Administration | Replace the network order and circuit directory. |
| `settings.assets.manage` | Admin: Manage Internal Assets | Administration | Import hardware and software asset inventories. |
| `resources.settings.manage` | Admin: Manage Resource Allocation Settings | Administration | Change the resource home base and equipment categories. |
| `settings.rss.manage` | Admin: Manage RSS Sources & Keywords | Administration | Bulk edit, import, and delete RSS feeds and keyword weights. |
| `settings.ai-smtp.manage` | Admin: Manage AI, SMTP & LLM Settings | Administration | Change AI provider, SMTP, and LLM connection settings. |
| `backup.manage` | Admin: Backup & Restore | Administration | Create, download, delete, stage, and restore backups. |
| `danger-zone.execute` | Admin: Danger Zone Operations | Administration | Delete records, clear tables, and run database maintenance. |
| `admin.legacy-api` | Admin: Legacy Administrator API | Administration | Use the retained /api/v1/admin/* compatibility routes. |
| `ai.functions.trigger` | Action: Trigger AI Functions | Legacy | Legacy grant; migrate to narrower report-generation permissions. |

`ai.functions.trigger` remains a legacy compatibility ability used by BLUF generation, SIEM triage, keyword recategorization, and scoring-rationale actions.

### Administration areas

The eleven `Admin:` abilities replace the former administrator-only routes, one per functional area, so each area can be delegated without full administrative access: email template defaults and signatures, facility locations, email contacts, network orders and circuits, internal assets, RSS sources and keywords, resource allocation settings (home base and equipment categories), AI/SMTP and LLM settings, backup and restore, danger zone, and the legacy `/api/v1/admin/*` API. They are granted to no role by default; administrators hold them through `system.admin`.

Operations that stay `system.admin`-only: granting `system.admin` or any other elevated permission (see below), editing a role that holds `system.admin`, assigning or managing accounts that hold an elevated role, deleting a role that holds `system.admin`, and administrator-assisted resets of individual accounts.

### Feature areas and moderators

The catalog groups feature permissions into **areas** (`areas` in `contracts/permission_catalog.json`): `aiops`, `email`, `fiber`, `logbook`, `regional`, `reports`, `resources`, and `threat`. Each page, tab, or action may carry `area`; `page.admin` is `shared` (includable in any area's roles). Each area names an elevated moderator permission, `<area>.admin` (for example `fiber.admin`, "Admin: Moderate Fiber Incident Console"). No moderator roles are seeded.

**Elevated** permissions (`elevated: true`) are conferred only by full administrators: `system.admin`, the five `identity.*` abilities, and every area moderator permission. A role holding one is an *elevated role*, and accounts holding an elevated role are *protected*: only `system.admin` holders can change them. Non-administrator role editors cannot add an elevated permission to a role, even one they hold; elevated permissions a role already has may stay.

An **area role** is a role whose permissions are all in one area (or shared), with at least one in that area and none elevated. A moderator of that area (holder of its `<area>.admin`) may add or remove an area role on any unprotected account when the moderator holds every permission and site type the role grants. Moderators reach `GET /user-admin/users` (a reduced directory), `GET /user-admin/roles` (the roles they may assign), and `PUT /user-admin/users/{username}/roles` (only added and removed roles are checked, so other roles on the account must stay unchanged); their own role also needs `page.admin` and `tab.admin.users`. They cannot invite, disable, reset, or edit accounts, and they cannot create a moderator: their own `<area>.admin` is elevated. Adding an area is a catalog edit; new moderator IDs are granted to no role, so no migration is needed. No moderator roles are seeded.

`reports.generate`, `reports.dispatch`, and `email.send` cover both dashboard briefs and the report builder, so they stay outside every area until they are split (which needs new IDs and a data migration); a briefs area does not exist yet.

### Role shadowing (preview)

A `system.admin` holder can preview the application as the union of chosen roles without an account holding them. The SPA sends `X-Shadow-Roles: <comma-separated, URI-escaped role names>` on every API request and `shadow=<same>` on the `/ws` connection; `ShadowAccess` replaces the session's roles, permissions, and site types with those roles' grants (unknown names are ignored). The header is ignored for sessions without `system.admin`, so it can only narrow access. Requests still run as the administrator's own user ID, so anything done while previewing is audited as the administrator, limited to the previewed access. `GET /auth/me` returns the shadowed `roles`, `permissions`, and `allowed_site_types` with `shadow: true`. Nothing is stored server-side; the roles live in the browser tab's sessionStorage until the preview banner's **Stop preview**, sign-in, or sign-out.

## Default roles

`DatabaseSeeder` creates missing built-in roles and never overwrites operator edits, except that `admin` always keeps `system.admin`:

- **`admin`**: `system.admin`. The bootstrap `admin` user is assigned this role when it is created.
- **`analyst`**: every page except `page.admin`, `page.operational-email`, and `page.fiber-incidents`, all non-administration tabs, and `threat.articles.pin`, `threat.articles.boost`, `data.sync`, `logbook.entries.submit`, `aiops.tickets.dispatch`, `aiops.alerts.acknowledge`, `aiops.maintenance.manage`, `risk.snapshot.generate`, `aiops.rca.run`, `resources.allocate`; all current site types.
- **`viewer`**: `page.dashboards`, `page.regional-grid`, `tab.dashboards.operational`, `tab.regional-grid.geospatial`; all current site types.
- **`user-admin`**: `page.admin`, `tab.admin.users`, `identity.users.manage`, `identity.recovery.review`, `identity.recovery-email.approve`; no site types.

`page.fiber-incidents`, the four `fiber.incidents.*` actions, and `fiber.admin` are not seeded to any role. Existing custom roles receive no Fiber Incident permissions automatically; administrators delegate the page and each required action explicitly.

`page.operational-email` is never granted by default because it reaches external recipients; sending and scheduling are separate abilities (`email.operational.send`, `email.operational.schedule`).

## Delegation

Role editors and user managers who do not hold `system.admin`:

- can grant only permission IDs and site types they hold themselves;
- cannot grant `system.admin` or edit a role that holds it;
- cannot grant elevated permissions (identity management or area moderation) to a role;
- cannot assign an elevated role and cannot manage accounts that hold one (user administrators assign any other role; area moderators only their area's roles);
- cannot delete a role that holds `system.admin`.

**Deleting roles** needs `identity.roles.delete` (separate from `identity.roles.manage`; granted to no role by default). A role can be deleted only when no user is assigned to it and no pending invitation names it; otherwise the API returns 409 with the counts. The built-in `admin`, `analyst`, `viewer`, and `user-admin` roles cannot be deleted because the seeder recreates them at startup. Deletion removes the role's permissions and site types and is audited as `role_deleted`. Shift-log entries keep the deleted role's name as history.

Role writes validate newly added permission IDs against the catalog. IDs a role already stores that the catalog no longer has (for example from a newer backup) are kept, ignored by authorization, and listed as `unknown_permissions` in role responses and the role editor.

## Enforcement by boundary

| Boundary | Enforcement |
|---|---|
| HTTP authentication | Middleware authenticates protected `/api/v1/*` requests from a Bearer token; sessions expire 24 hours after sign-in. Public auth/recovery, health/readiness, and restore-status routes are explicit exceptions. |
| HTTP authorization | `[RequirePage]`, `[RequireAction]`, `[RequireAnyPage]`, `[RequireAnyAction]`, and `[RequireAny]` (any of a mix of pages, tabs, and abilities) check permission IDs through `EffectiveAccess`. A 401 means no valid session; a 403 keeps the session and names the missing permission `id` and `label`. Each denial is logged at Warning (user, permission, route) and never written to the audit log. |
| Operational Email | Every route needs `page.operational-email`. `POST /send` needs `email.operational.send`; `POST /schedule` and `DELETE /scheduled/{id}` need `email.operational.schedule`; template-default and signature management need `email.templates.manage`. |
| Resource Allocation | Sites, equipment, and techs (shared by the board and both record tabs) need `page.resources` with `tab.resources.board`, `tab.resources.equipment`, or `tab.resources.personnel`; equipment categories need the board or equipment tab; the home base read opens with any tab. Each of these reads also accepts `resources.settings.manage` alone, for Administration -> Resource Allocation. The readiness brief needs `page.resources` and `tab.resources.brief`; generating it also needs `reports.generate`. Record edits need `page.resources` and `resources.manage`; assignments need `page.resources` and `resources.allocate` or `resources.manage`; home base and equipment category changes need `resources.settings.manage`. |
| Fiber Incident Console | Every route requires `page.fiber-incidents`. Create, response management, communication, and close/retry additionally require `fiber.incidents.create`, `fiber.incidents.manage`, `fiber.incidents.communications.send`, and `fiber.incidents.close`, respectively. These grants are not added to analyst/custom roles automatically; incident sends do not require the Operational Email page grant. |
| Shared map warnings | `GET /maps/high-alert-weather-warnings` accepts one of `page.threat-telemetry`, `page.regional-grid`, `page.aiops-rca`, `page.resources`, or `page.admin`. No tab or site-scope check applies because the response contains no site-specific data. |
| Article actions | `/dashboard/articles/toggle-pin`, `/boost-score`, and `/generate-bluf` accept `page.dashboards` or `page.threat-telemetry` with `tab.dashboards.operational` or `tab.threat-telemetry.rss`, plus `threat.articles.pin`, `threat.articles.boost`, or `ai.functions.trigger`. |
| Administration areas | Former administrator-only routes need their area ability (see above) in addition to their page/tab permission. Backup routes need `page.admin`, `tab.admin.backup`, and `backup.manage`; asset inventory reads need `page.admin` and `tab.admin.assets` (imports need `settings.assets.manage`); the AIOps alert and timeline clears need `page.admin`, `tab.admin.danger`, and `aiops.data.clear`. |
| Site scope | Alert, timeline, grid, location, and WebSocket data are filtered to the user's effective site types; mutations validate the target site. Global RCA reports require every site type. |
| WebSocket | Requires an active session, `page.aiops-rca`, and `tab.aiops-rca.board`; sessions and permissions are revalidated. `INVESTIGATING_UPDATE` and `RCA_UPDATE` need `aiops.tickets.dispatch`. Denials are logged like HTTP denials. |
| Application commands | Commands that decide access inline (Shift Logbook ownership and history, settings secrets, site filtering) use the same `EffectiveAccess`. |
| Audit log | Role creation/updates/deletion (`role_created`, `role_updated`, `role_deleted`) and role assignments (`user_role_changed`) record the actor and the permissions or roles added and removed. |

## Shift Logbook roles

Shift-log entries are partitioned by role name. Holders of `logbook.roles.all` (administrators included) may read, summarize, and post under any role; other users read and write one of their own roles at a time and fall back to their first role.

## Upgrade conversion

The `ConvertToRoleBasedAccess` migration converts legacy role data once. See [Migration Compatibility](MIGRATION_COMPATIBILITY.md#role-based-access-conversion).

`GrantRbacFollowUpPermissions` then keeps existing access after the permissions audit follow-up: every role with `page.resources` receives the four `tab.resources.*` tabs, every role with `reports.dispatch` receives `reports.library.manage`, roles with `settings.assets.manage` or `backup.manage` receive `page.admin` and their Administration tab, and roles with `aiops.data.clear` and `tab.admin.danger` receive `page.admin`. Generating the readiness brief moved from `resources.allocate`/`resources.manage` to `reports.generate` and is not granted by the migration.

See [API Reference](API.md) for route-by-route requirements and [User Guide](USER_GUIDE.md) for the end-user view.
