# `IInfrastructureContextStore`

**Source:** [`src/NocIfc.Application/Abstractions/Reporting/IInfrastructureContextStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Reporting/IInfrastructureContextStore.cs)

This read-only port supplies events that may explain reduced infrastructure stability. `GetAsync(fromUtc, toUtc, scope)` returns an `InfrastructureContext` with:

- SolarWinds alerts open during the window, including the total and per-site/event-category groups;
- sites under maintenance now;
- Fiber Incident Console incidents open during the window;
- NWS weather alerts in effect during the window;
- Operational Emails sent from 14 days before the window through its end, including composer field values;
- shift log entries written during the window.

`InfrastructureContextScope(Alerts, FiberIncidents, Weather, OperationalEmails, SiteTypes, ShiftLogs, ShiftLogRoles)` limits the data. A false feature flag leaves its list empty. A null `SiteTypes` includes every site type; otherwise, alerts and maintenance sites are limited to the listed types. A null `ShiftLogRoles` includes every role; otherwise, shift logs are limited to the listed author roles.

[`SqliteInfrastructureContextStore`](../../../NocIfc.Infrastructure/Persistence/Sqlite/SqliteInfrastructureContextStore.md) implements this port. [`InfrastructureStabilityBriefCommands`](../../Features/Reporting/InfrastructureStabilityBriefCommands.md) uses it.
