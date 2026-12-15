# `NocIfc.Api/Contracts/EmailContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/EmailContracts.cs`](../../../../src/NocIfc.Api/Contracts/EmailContracts.cs)

## Email request DTOs

`RegionalSitrepEmailRequest` carries recipients, the compile-map `analytics` JSON object, `p1_at_risk`, briefing, and analyst notes. `HazardSitrepEmailRequest` carries recipients and `HazardSitrepSiteRequest` rows (site, priority, hazard, severity). `BriefBroadcastRequest` contains the target `email`/recipient string used by saved-brief broadcasts.

These are transport types only. `EmailController` checks null/shape, [`RegionalSitrepEmailCommands`](../../NocIfc.Application/Features/Email/RegionalSitrepEmailCommands.md) validates bounds and builds the HTML and attachments, and `BriefBroadcastCommands` resolves saved briefs. No request type accepts caller-built HTML or attachment bytes.
