# `ThreatSourceFreshnessQueries`

**Source:** [`src/NocIfc.Application/Features/Threat/ThreatSourceFreshnessQueries.cs`](../../../../../src/NocIfc.Application/Features/Threat/ThreatSourceFreshnessQueries.cs)

## Purpose

Classifies the latest source poll independently from article/incident counts.

## Status rules

Disabled sources are `disabled`; a missing state is `unknown`; a failed first poll is `error`. A successful zero-item poll is `empty`, a recent success after a later failure is `degraded`, and a last success older than twice the positive scheduled interval is `stale`; otherwise it is `current`. Global assessments use these statuses to report complete, partial, or unavailable inputs.
