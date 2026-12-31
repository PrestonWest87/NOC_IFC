# `NocIfc.Domain/Resources/ResourceEntries.cs`

**Source:** [`src/NocIfc.Domain/Resources/ResourceEntries.cs`](../../../../src/NocIfc.Domain/Resources/ResourceEntries.cs)

## Records

- `EquipmentEntry` is one stored equipment item with its location resolved for reading. `SiteId`/`SiteName` are set for a `SITE` location; `IsPermanent` marks equipment permanently installed there. For a `TECH` location, `TechId`/`TechName` identify the holder and `TechSiteKind`/`TechSiteId`/`TechSiteName` are the holder's current site, joined in at read time. The tech's site is never copied onto the equipment row.
- `EquipmentValue` is validated equipment input from [`ResourceCommands`](../../NocIfc.Application/Features/Resources/ResourceCommands.md). Only the field that matches `LocationKind` is non-null, and `IsPermanent` is true only for `SITE`.
- `PersonnelEntry` is one field technician with a monitored-site name joined when applicable. The API resolves `REMOTE` to the display name `Remote`; it is not a monitored facility. `OffDutyUntilUtc` is the optional scheduled return instant, stored as UTC. Techs are records, not user accounts.
- `PersonnelValue` is validated personnel input; `SiteId` is set only when `SiteKind` is `SITE` (it is null for `CAMPUS` and `REMOTE`), and `OffDutyUntilUtc` only for an expiring `OFF_DUTY` status. `REMOTE` is independent of status and does not exclude an `AVAILABLE` tech from the roster or readiness.
- `ResourceSiteEntry` is a fiber site with the operator's status (`ManualStatus`, `GOOD` when none was set), the operator's optional comment (`Note`), who set it and when, and the status its equipment implies (`EquipmentStatus`, derived on every read). `Status` is the more severe of the two, so equipment never clears an operator's status and an operator cannot hide degrading equipment. It carries no AIOps data.
- `EquipmentCategoryEntry` is an equipment type: key, label, list order, and how many items use it.
- `ReadinessBrief` is the latest readiness brief (Markdown) and its generation time; both are null before the first one.
- `HomeBase` is the monitored site the `CAMPUS` kind stands for. `Name` falls back to `LR Campus` (`DefaultName`) when no site is set.

## `ResourceRules`

The only copy of the Resource Allocation rules; the API serves them (`GET /resources/rules`) so the UI never restates them, and the readiness brief's facts quote them.

- `SiteStatuses` (most severe first), `EquipmentStatuses`, and `PersonnelStatuses`.
- `StatusLocations`: where movable equipment in each status may be (`READY` and `FAILED` anywhere, `DEPLOYED` at a site or with a tech, `MAINTENANCE` at the home base or offsite, `UNAVAILABLE` offsite). `InstallStatuses`: a permanent install stays at its site and may be `READY`, `DEPLOYED`, `MAINTENANCE`, or `FAILED`. `StatusAllowed` applies both.
- Readiness points: `MovableScores` (`READY` 1, others 0; `UNAVAILABLE` is absent, so not counted), `InstallScores` (`READY` 1, others 0), `PersonnelScores` (`AVAILABLE` 1, `EN_ROUTE` 0.5, others 0), and `SiteScores` (`GOOD` 1, `DEGRADED` 0.5, `DOWN` 0).
- `DegradingMovableStatuses` (`FAILED`) and `DegradingInstallStatuses` (`DEPLOYED`, `MAINTENANCE`, `FAILED`): `EquipmentStatus` is `DEGRADED` when any item at the site, including items a tech carries there (`EquipmentSiteId`), has one of these; equipment never makes a site `DOWN`. `Worst` picks the more severe status.

Resource timestamps are UTC. The API accepts/displays the optional OFF_DUTY end as an America/Chicago wall time and converts it to/from UTC storage. See [Database Schema §2.46–2.47](../../../reference/DATABASE_SCHEMA.md).
