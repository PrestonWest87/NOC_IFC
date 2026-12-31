# `InfrastructureStabilityCommands`

**Source:** [`src/NocIfc.Application/Features/Reporting/InfrastructureStabilityCommands.cs`](../../../../../src/NocIfc.Application/Features/Reporting/InfrastructureStabilityCommands.cs)

## Purpose

Imports the SolarWinds stability workbook and summarizes stored samples for the Global Dashboards Infrastructure tab. [`InfrastructureStabilityBriefCommands`](InfrastructureStabilityBriefCommands.md) uses `GetAsync` for the AI brief.

## Contract

- `ImportAsync` parses the workbook with [`InfrastructureStabilityWorkbook`](InfrastructureStabilityWorkbook.md) in Central time (`SchedulerScheduleClock.CentralTimeZone`). The SolarWinds server is assumed to report Central wall time.

  The command upserts all samples in one store call and deletes samples older than `RetentionDays` (90) before `nowUtc`. It writes nothing if parsing fails. The result includes the sample count, distinct device count, and metric IDs present.
- `GetAsync(nowUtc)` reads hourly averages across devices from the last `HistoryDays` (30) Central calendar days. It returns metrics in `Metrics` order and omits metrics with no samples.

  For each metric, `Current` contains averages from the 24 hours ending at the newest sample; the start of that window is exclusive. `LatestUtc` gives the newest sample time. `Daily` contains averages per Central day, oldest first.

  Each `InfrastructureStabilityValues` set contains availability, response time, packet loss, and percent down. Averages skip missing detail values; a detail average is null if no sample has that value. Averages are not rounded, and each hour counts equally.

  `Devices` lists devices that reported in the metric's 24-hour window. `Lowest` lists up to `MaxLowestDevices` (10) of those devices with availability below 100%, lowest first. The command makes one `GetDevicesAsync` call per metric.
