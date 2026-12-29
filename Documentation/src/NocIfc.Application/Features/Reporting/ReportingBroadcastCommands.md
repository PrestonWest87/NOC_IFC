# `ReportingBroadcastCommands`

**Source:** [`src/NocIfc.Application/Features/Reporting/ReportingBroadcastCommands.cs`](../../../../../src/NocIfc.Application/Features/Reporting/ReportingBroadcastCommands.cs)

## Purpose

Validates recipients, converts Markdown to safe HTML, and sends Daily Fusion or custom reports through `IEmailSender`. Custom reports use the shared [`EmailLayout`](../Email/EmailLayout.md) card.

## Bounds and rendering

Daily Fusion bounds date/content/recipient text; custom reports additionally bound title and require nonblank content. Both allow at most 20 recipients, parsed by the shared `EmailAddressRules.ParseList` with an explicit limit. Report titles and bodies are emoji-stripped before email rendering; titles/dates are HTML-encoded, and Markdown rendering supports paragraphs, headings, lists, and inline emphasis after encoding to prevent raw HTML injection.
