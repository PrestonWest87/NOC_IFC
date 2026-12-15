# `IThreatHuntingStore`

**Source:** [`src/NocIfc.Application/Abstractions/Threat/IThreatHuntingStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Threat/IThreatHuntingStore.cs)

## Purpose

Persistence and external-event port for Threat Hunting IOC pivots, bounded article search, and the Elastic event cache.

## Contract

IOC/article queries receive UTC cutoffs and result limits. Elastic cache reads receive paging/lookback values; writes add normalized event batches. Query-term validation, quoting, IOC pivot construction, and paging bounds are handled by `ThreatHuntingQueries`/`ThreatHuntingCommands`.
