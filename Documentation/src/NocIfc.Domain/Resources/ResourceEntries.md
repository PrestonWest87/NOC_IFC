# `NocIfc.Domain/Resources/ResourceEntries.cs`

**Source:** [`src/NocIfc.Domain/Resources/ResourceEntries.cs`](../../../../src/NocIfc.Domain/Resources/ResourceEntries.cs)

## Records

- `EquipmentEntry` is one stored equipment item with its location resolved for reading. `SiteId`/`SiteName` are set for a `SITE` location; `IsPermanent` marks equipment permanently installed there. For a `TECH` location, `TechId`/`TechName` identify the holder and `TechSiteKind`/`TechSiteId`/`TechSiteName` are the holder's current site, joined in at read time. The tech's site is never copied onto the equipment row.
- `EquipmentValue` is validated equipment input from [`ResourceCommands`](../../NocIfc.Application/Features/Resources/ResourceCommands.md). Only the field that matches `LocationKind` is non-null, and `IsPermanent` is true only for `SITE`.
- `PersonnelEntry` is one field technician with `SiteName` resolved. Techs are records, not user accounts.
- `PersonnelValue` is validated personnel input; `SiteId` is set only when `SiteKind` is `SITE`.
- `ResourceSiteEntry` is a fiber site with its single current Resource Allocation status (`DOWN`, `GOOD`, or `DEGRADED`) and who last changed it; `UpdatedBy` is null for automatic recomputations. It carries no AIOps data.
- `EquipmentCategoryEntry` is an equipment type: key, label, list order, and how many items use it.
- `ReadinessBrief` is the latest readiness brief (Markdown) and its generation time; both are null before the first one.
- `HomeBase` is the monitored site the `CAMPUS` kind stands for. `Name` falls back to `LR Campus` (`DefaultName`) when no site is set.

Timestamps are UTC. See [Database Schema §2.46–2.47](../../../DATABASE_SCHEMA.md).
