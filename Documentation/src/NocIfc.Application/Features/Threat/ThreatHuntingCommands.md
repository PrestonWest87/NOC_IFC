# `ThreatHuntingCommands`

**Source:** [`src/NocIfc.Application/Features/Threat/ThreatHuntingCommands.cs`](../../../../../src/NocIfc.Application/Features/Threat/ThreatHuntingCommands.cs)

## Purpose

Synchronizes high-severity Elastic events into SQLite and generates bounded LLM triage for selected SIEM events.

## Bounds and failure behavior

Elastic lookback is 1–168 hours; absent endpoint returns `skipped`, provider/persistence errors return a safe error result, and caller cancellation propagates. SIEM triage accepts 1–50 events with serialized payload at most 100,000 characters; messages are truncated for the LLM prompt and bracketed as untrusted data. Disabled AI and provider failures return warning text rather than throwing raw provider details.
