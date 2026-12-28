# `InternalBriefGenerationCommands`

**Source:** [`src/NocIfc.Application/Features/Dashboard/InternalBriefGenerationCommands.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/InternalBriefGenerationCommands.cs)

## Purpose

Generates an internal asset-risk brief from the latest persisted risk snapshot and recent CISA KEVs.

## Pipeline and failure behavior

Hardware/software/KEV facts and intermediate map output are marked as untrusted evidence and formatted into bounded map batches using the configured context preference and discovered model limits. Unavailable metadata falls back to 245,760 input/16,384 output tokens. Each map, reduction, and synthesis call requests the provider maximum output bounded by remaining context, and the saved Internal Brief reasoning override (null inherits the shared mode) applies throughout. The shared adapter stitches output-limit continuations. The latest persisted Internal CIS assessment supplies a qualitative posture label and is used to validate the generated narrative, but raw scores, components, applied settings, and source evidence are neither passed to synthesis nor appended to the saved brief. Final output is rejected if it reintroduces those diagnostics. Every map/reduce and final synthesis response is checked for empty, warning, or known incomplete-report text. Any failure returns an error without overwriting the last successful brief. A complete final report is emoji-stripped before it is saved through `IOperationalDashboardStore`, with progress reported to the API state holder; dashboard reads sanitize older persisted content.
