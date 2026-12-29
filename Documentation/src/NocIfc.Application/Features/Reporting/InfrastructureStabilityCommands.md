# `InfrastructureStabilityCommands`

**Source:** [`src/NocIfc.Application/Features/Reporting/InfrastructureStabilityCommands.cs`](../../../../../src/NocIfc.Application/Features/Reporting/InfrastructureStabilityCommands.cs)

## Purpose

Imports the SolarWinds stability workbook and summarizes stored samples for the Global Dashboards Infrastructure tab. [`InfrastructureStabilityBriefCommands`](InfrastructureStabilityBriefCommands.md) uses `GetAsync` for the AI brief.

## Contract

- `ImportAsync` parses with [`InfrastructureStabilityWorkbook`](InfrastructureStabilityWorkbook.md) in Central time (`SchedulerScheduleClock.CentralTimeZone`; the SolarWinds server is assumed to report Central wall time), then upserts all samples in one store call, deleting samples older than `RetentionDays` (90) before `nowUtc`. Nothing is written if parsing fails. Returns the sample count, the distinct device count, and the metric ids present.
- `GetAsync(nowUtc)` reads hourly averages across devices from the last `HistoryDays` (30) Central calendar days and returns, per metric in `Metrics` order and only when it has samples: `Current`, the averages of samples in the 24 hours ending at the newest sample (exclusive start); `LatestUtc`; and `Daily`, the averages per Central day, oldest first. Each average set (`InfrastructureStabilityValues`) has availability plus response time, packet loss, and percent down; a detail average skips missing values and is null when no sample has it. Averages are not rounded; each hour counts equally. Each metric also carries `Devices`, the devices that reported in its 24-hour window, and `Lowest`, up to `MaxLowestDevices` (10) of them below 100% there, lowest first (one `GetDevicesAsync` call per metric).
