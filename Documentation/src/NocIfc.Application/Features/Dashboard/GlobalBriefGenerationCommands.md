# `GlobalBriefGenerationCommands`

**Source:** [`src/NocIfc.Application/Features/Dashboard/GlobalBriefGenerationCommands.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/GlobalBriefGenerationCommands.cs)

## Purpose

Builds the US critical-infrastructure threat brief from current OSINT, CISA, cloud, weather, and perimeter data.

## Pipeline and output

The command loads up to 500 WATCH-or-higher scored/uncertain articles from the preceding 24 hours, up to 300 persisted CISA KEVs, non-maintenance cloud outages (at most 30), and Arkansas hazards. Article title, source, date, category, score band, summary, and bounded full content are passed in context-sized map batches. The saved Admin AI context-window setting is loaded for each generation and drives map chunk size, reduction batch size, bounded evidence payloads, and token budgets (falling back to 128,000 when unset). Cyber and physical map outputs are hierarchically reduced into compact evidence digests, then synthesized into a narrative report with a short BLUF and three-to-five evidence-supported actions. It uses a report-section hierarchy similar to the Internal Asset Risk Brief, but covers external/global OSINT and regional conditions only; it does not correlate against internal assets. The report groups related KEVs and mentions at most five selected CVEs instead of emitting the catalog as a long list. The calculated Global CIS assessment is used only to reject a conflicting named level; no CIS score block, applied settings, or source-sync diagnostics are included in the report. Failed/incomplete mapping, reduction, synthesis, or save operations preserve the previous successful brief; sanitized provider errors are included in generation failures, and progress is emitted to the caller.
