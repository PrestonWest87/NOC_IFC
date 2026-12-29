# `SavedReportCommands`

**Source:** [`src/NocIfc.Application/Features/Reporting/SavedReportCommands.cs`](../../../../../src/NocIfc.Application/Features/Reporting/SavedReportCommands.cs)

## Purpose

Provides bounded commands for the saved/shared report library.

## Contract

`GetAllAsync` preserves store order and strips emojis from returned report titles and bodies so older library entries display cleanly without rewriting storage. `SaveAsync` strips emojis from new titles and bodies, defaults missing title/author/content, limits them to 200/120/200,000 characters, and writes with current UTC time. `DeleteAsync` delegates by report ID; API authorization and actor policy are enforced outside this command.
