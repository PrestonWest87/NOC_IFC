# `NocIfc.Api/Contracts/ThreatHuntingContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/ThreatHuntingContracts.cs`](../../../../src/NocIfc.Api/Contracts/ThreatHuntingContracts.cs)

## Threat Hunting projections and input parsing

`ThreatHuntingIocResponse` deliberately preserves historical mixed-case keys (`Type`, `Indicator`, `Context`, `Detected`, `Source Article`) alongside `sources` and `article_count`; this is a frontend compatibility contract. `ElasticEventResponse` and `ElasticEventsPageResponse` map local Elastic cache rows and page metadata.

`SiemTriageRequest.ToEvents()` requires 1–50 non-null event objects. `SiemTriageEventRequest` accepts scalar string/number forms for ID and severity (severity may be decimal; ID may not) and bounds timestamp/index/message/IP/category lengths to 64/256/2,000/128/256 characters. Unsupported JSON shapes throw `ArgumentException` for controller mapping to 422; total serialized payload size is enforced by the application command and maps to 413.

See [`ThreatHuntingController`](../Controllers/ThreatHuntingController.md) and [`ThreatHuntingCommands`](../../NocIfc.Application/Features/Threat/ThreatHuntingCommands.md).
