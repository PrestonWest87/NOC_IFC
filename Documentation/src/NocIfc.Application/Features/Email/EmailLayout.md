# `EmailLayout`

**Source:** [`src/NocIfc.Application/Features/Email/EmailLayout.cs`](../../../../../src/NocIfc.Application/Features/Email/EmailLayout.cs)

## Purpose

`EmailLayout.Card(title, generatedAt, headerColor, subtitleColor, bodyHtml)` returns a branded HTML card. [`BriefBroadcastCommands`](BriefBroadcastCommands.md) uses it for Unified, Global, and Internal brief emails. [`ReportingBroadcastCommands`](../Reporting/ReportingBroadcastCommands.md) uses it for custom report emails.

The card has a grey frame, a coloured header with the title and "Generated" time, the body, and an "Internal Use Only" footer.

The title and generation time are HTML-encoded. `bodyHtml` is inserted as-is, so callers pass HTML they built from encoded values or the safe Markdown renderer.

Operational Email messages, the Daily Fusion report, and Regional Grid sitreps intentionally keep their own simpler formats.
