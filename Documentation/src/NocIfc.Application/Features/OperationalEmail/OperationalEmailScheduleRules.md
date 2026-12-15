# `OperationalEmailScheduleRules`

**Source:** [`src/NocIfc.Application/Features/OperationalEmail/OperationalEmailScheduleRules.cs`](../../../../../src/NocIfc.Application/Features/OperationalEmail/OperationalEmailScheduleRules.cs)

## Purpose

Validates one-time/daily/weekly email schedules and computes the next Central-time occurrence.

## Schedule behavior

One-time sends require a future `DateTimeOffset` and are stored as UTC. Recurring schedules require `HH:mm`, use `America/Chicago`, and weekly schedules require weekday 0–6 (Monday–Sunday). On a DST gap, the clock walks backward to find a valid Central offset; on an overlap it chooses the larger offset deterministically. If today's occurrence is not strictly after `now`, the next daily/weekly date is selected.
