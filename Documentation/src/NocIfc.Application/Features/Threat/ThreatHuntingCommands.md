# `ThreatHuntingCommands`

**Source:** [`src/NocIfc.Application/Features/Threat/ThreatHuntingCommands.cs`](../../../../../src/NocIfc.Application/Features/Threat/ThreatHuntingCommands.cs)

## Purpose

Synchronizes high-severity Elastic events into SQLite and generates bounded LLM triage for selected SIEM events.

## Bounds and failure behavior

`IsElasticConfiguredAsync` reports whether an Elasticsearch address is set (database override or `ELASTIC_URL`), so the UI can show a "not set up" state instead of an error. Elastic lookback is 1–168 hours; an absent endpoint returns `skipped` ("Elasticsearch is not set up: no server address is configured."), an out-of-range maximum result count returns `error`, provider/persistence errors return a safe error result, and caller cancellation propagates. SIEM triage accepts 1–50 events with serialized payload at most 100,000 characters; future-dated article matches are excluded, result ordering is stable, and the bounded messages are delimited as untrusted `SIEM_DATA`. Its task token ceiling is clamped to discovered model limits, with 245,760 input/16,384 output fallback; output-limit continuations are stitched before returning. Disabled AI and incomplete/provider failures return warning text rather than throwing raw provider details.
