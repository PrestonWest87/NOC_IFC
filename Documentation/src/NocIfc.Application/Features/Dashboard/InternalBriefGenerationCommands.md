# `InternalBriefGenerationCommands`

**Source:** [`src/NocIfc.Application/Features/Dashboard/InternalBriefGenerationCommands.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/InternalBriefGenerationCommands.cs)

## Purpose

Generates an internal asset-risk brief from the latest persisted risk snapshot and recent CISA KEVs.

## Pipeline and failure behavior

Hardware/software JSON is formatted into bounded map batches using the configured context window. The brief receives the latest persisted Internal CIS assessment and includes its deterministic score/level/status, evidence, and applied adjustments; narrative cannot replace those values. Every map/reduce and final synthesis response is checked for empty, warning, or known incomplete-report text. Any failure returns an error without overwriting the last successful brief. A complete final report is saved through `IOperationalDashboardStore`, with progress reported to the API state holder.
