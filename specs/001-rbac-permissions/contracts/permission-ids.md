# Contract: Permission IDs and Frozen Legacy Map

Every catalog entry gains an `id`. The current `key` stays as the display label. The **Legacy keys** column is the frozen migration map (research R3): a role holding any listed legacy key receives the ID.

## Pages

| ID | Label (current key) | Legacy keys |
|---|---|---|
| `page.dashboards` | Global Dashboards | `Global Dashboards` |
| `page.threat-telemetry` | Threat Telemetry | `Threat Telemetry` |
| `page.regional-grid` | Regional Grid | `Regional Grid` |
| `page.threat-hunting` | Threat Hunting & IOCs | `Threat Hunting & IOCs` |
| `page.aiops-rca` | AIOps RCA | `AIOps RCA` |
| `page.shift-logbook` | Shift Logbook | `Shift Logbook` |
| `page.reporting` | Reporting & Briefings | `Reporting & Briefings` |
| `page.operational-email` | Operational Email | `Operational Email` |
| `page.resources` | Resource Allocation | `Resource Allocation`, `Resource Management` |
| `page.admin` | Settings & Admin | `Settings & Admin` |
| `page.keyword-analysis` | Keyword Analysis | `Keyword Analysis` |

## Tabs

`tab.<page>.<ui tab value>`, one per existing tab key. Each legacy key is the tab's current `key`:

| Group | IDs |
|---|---|
| Dashboards | `tab.dashboards.operational`, `tab.dashboards.global-risk`, `tab.dashboards.internal-risk`, `tab.dashboards.unified-brief` |
| Threat Telemetry | `tab.threat-telemetry.rss`, `tab.threat-telemetry.cisa-kev`, `tab.threat-telemetry.cloud`, `tab.threat-telemetry.crime` |
| Regional Grid | `tab.regional-grid.geospatial`, `.executive`, `.hazard`, `.matrix`, `.alerts`, `.atmos` |
| Threat Hunting | `tab.threat-hunting.ioc`, `tab.threat-hunting.hunt`, `tab.threat-hunting.siem` (legacy `Tab: Reporting -> Elastic SIEM Report`) |
| AIOps RCA | `tab.aiops-rca.board`, `tab.aiops-rca.predictive`, `tab.aiops-rca.correlation` |
| Shift Logbook | `tab.shift-logbook.active`, `tab.shift-logbook.history` |
| Reporting | `tab.reporting.daily-fusion`, `tab.reporting.builder`, `tab.reporting.library` |
| Settings | `tab.admin.facilities`, `.email-contacts`, `.network-orders`, `.assets`, `.rss`, `.ai-smtp`, `.application`, `.users`, `.audit-log`, `.backup`, `.danger` |

## Abilities (existing)

| ID | Legacy key |
|---|---|
| `threat.articles.pin` | `Action: Pin Articles` |
| `threat.articles.boost` | `Action: Boost Threat Score` |
| `data.sync` | `Action: Manually Sync Data` |
| `reports.generate` | `Action: Generate Reports` |
| `risk.snapshot.generate` | `Action: Generate Risk Snapshot` |
| `aiops.rca.run` | `Action: Run RCA Analysis` |
| `aiops.data.clear` | `Action: Clear AIOps Data` |
| `reports.dispatch` | `Action: Dispatch Exec Report` |
| `email.send` | `Action: Send Email` |
| `logbook.entries.submit` | `Action: Submit Shift Log` |
| `logbook.entries.manage` | `Action: Manage Shift Logs` |
| `aiops.tickets.dispatch` | `Action: Dispatch RCA Tickets` |
| `aiops.alerts.acknowledge` | `Action: Acknowledge RCA Alerts` |
| `aiops.maintenance.manage` | `Action: Manage Site Maintenance` |
| `resources.allocate` | `Action: Allocate Resources` |
| `resources.manage` | `Action: Manage Resources` |
| `risk.scoring.manage` | `Action: Adjust Risk Scoring Overrides` |
| `settings.scheduler.manage` | `Action: Manage Scheduler Settings` |
| `settings.application.manage` | `Action: Manage Application Settings` |
| `identity.users.manage` | `Action: Manage Users` |
| `identity.roles.manage` | `Action: Manage Roles` |
| `identity.recovery.review` | `Action: Review Account Recovery Requests` |
| `identity.recovery-email.approve` | `Action: Approve Recovery Email Changes` |
| `ai.functions.trigger` | `Action: Trigger AI Functions` |

## Abilities (new)

| ID | Label | Granted by migration to |
|---|---|---|
| `system.admin` | System: Full Administrative Access | roles named `admin`/`administrator` |
| `email.operational.send` | Action: Send Operational Email | roles with `Operational Email` (split, FR-011) |
| `email.operational.schedule` | Action: Schedule Operational Email | roles with `Operational Email` (split, FR-011) |
| `identity.roles.delete` | Action: Delete Roles | none (new; administrators via `system.admin`) |
| `email.templates.manage` | Admin: Manage Email Template Defaults & Signatures | none (formerly admin-only) |
| `settings.facilities.manage` | Admin: Manage Facility Locations | none |
| `settings.email-contacts.manage` | Admin: Manage Email Contacts | none |
| `settings.network-orders.manage` | Admin: Manage Network Orders & Circuits | none |
| `settings.assets.manage` | Admin: Manage Internal Assets | none |
| `resources.home-base.manage` | Admin: Manage Resource Home Base | none |
| `settings.ai-smtp.manage` | Admin: Manage AI, SMTP & LLM Settings | none |
| `backup.manage` | Admin: Backup & Restore | none |
| `danger-zone.execute` | Admin: Danger Zone Operations | none |
| `admin.legacy-api` | Admin: Legacy Administrator API | none |

"None" is safe because those operations were administrator-only, and administrators keep them through `system.admin`.

## Operations that stay `system.admin`-only

Granting or removing `system.admin`, editing a role that holds it, and the identity actions in `UserAdminCommands` currently gated by `IsAdministrator` (editing verified non-display emails, assigning elevated roles). These are the "inherently full-admin" exception in FR-005.
