# `SchedulerScheduleClock`

**Source:** [`src/NocIfc.Application/Features/Settings/SchedulerScheduleClock.cs`](../../../../../src/NocIfc.Application/Features/Settings/SchedulerScheduleClock.cs)

## Purpose

Converts one registry schedule into its next UTC occurrence.

## Algorithm and time-zone behavior

- Interval schedules add a positive minute/hour interval to the supplied UTC instant; unsupported units and non-positive intervals are rejected.
- Daily/weekly schedules require `America/Chicago` and exact 24-hour `HH:mm` input. The search starts from the Central local date and checks up to seven days.
- A nonexistent spring-forward wall time advances minute-by-minute for at most 180 minutes. An ambiguous fall-back wall time selects the larger Central UTC offset, producing one deterministic occurrence.
- The first occurrence strictly later than the supplied instant is returned as UTC; invalid settings or failure to find an occurrence throw `ArgumentException`/`InvalidOperationException`.
