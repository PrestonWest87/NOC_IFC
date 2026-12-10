# `ThreatSourceSyncState`

**Source:** [`src/NocIfc.Domain/Threat/ThreatSourceSyncState.cs`](../../../../../src/NocIfc.Domain/Threat/ThreatSourceSyncState.cs)

## Purpose

Latest poll metadata for one RSS feed, CISA KEV source, or crime source. RSS keys use stable `rss:<feed_id>` values; CISA and crime use fixed keys.

The record carries attempt/success timestamps, a bounded failure kind, optional HTTP status/duration, and non-negative seen/added counts. The freshness classification is derived by `ThreatSourceFreshnessQueries`; successful empty results remain distinct from failed or stale data.
