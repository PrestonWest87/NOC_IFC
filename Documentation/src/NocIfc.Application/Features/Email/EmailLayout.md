# `EmailLayout`

**Source:** [`src/NocIfc.Application/Features/Email/EmailLayout.cs`](../../../../../src/NocIfc.Application/Features/Email/EmailLayout.cs)

## Purpose

`EmailLayout.Card(title, generatedAt, headerColor, subtitleColor, bodyHtml)` returns the branded HTML card shared by the Unified, Global, and Internal brief emails ([`BriefBroadcastCommands`](BriefBroadcastCommands.md)) and custom report emails ([`ReportingBroadcastCommands`](../Reporting/ReportingBroadcastCommands.md)): a grey frame, a coloured header with the title and "Generated" time, the body, and the "Internal Use Only" footer.

The title and generation time are HTML-encoded. `bodyHtml` is inserted as-is, so callers pass HTML they built from encoded values or the safe Markdown renderer.

Operational Email messages, the Daily Fusion report, and Regional Grid sitreps intentionally keep their own simpler formats.
