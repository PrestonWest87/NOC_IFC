# `GlobalBriefGenerationCommands`

**Source:** [`src/NocIfc.Application/Features/Dashboard/GlobalBriefGenerationCommands.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/GlobalBriefGenerationCommands.cs)

## Purpose

Builds the US critical-infrastructure threat brief from current OSINT, CISA, cloud, weather, and perimeter data.

## Pipeline and output

The command loads the current `ExecutiveIntelQueries` assessment, up to 500 WATCH-or-higher scored/uncertain articles from the preceding 24 hours, up to 300 persisted CISA KEVs (not just entries added that day), non-maintenance cloud outages (at most 30), and Arkansas hazards. Article title, source, date, category, score band, summary, and bounded full content are passed in context-sized map batches; U.S./international, CI, and APT relevance is considered across the full content. The brief retains all distinct mapped items rather than truncating each sector, actor, or CVE section to a small fixed count. Physical map findings are included alongside the structured hazard and crime context. A deterministic Global CIS assessment block remains authoritative; generated prose that claims a conflicting level is rejected. Failed/incomplete mapping or save operations preserve the previous successful brief; progress is emitted to the caller.
