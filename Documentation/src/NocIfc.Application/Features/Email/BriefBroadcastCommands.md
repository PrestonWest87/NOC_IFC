# `BriefBroadcastCommands`

**Source:** [`src/NocIfc.Application/Features/Email/BriefBroadcastCommands.cs`](../../../../../src/NocIfc.Application/Features/Email/BriefBroadcastCommands.cs)

## Purpose

Builds HTML broadcasts for Unified, Global, and Internal briefs using persisted content and current risk labels, inside the shared [`EmailLayout`](EmailLayout.md) card.

## Delivery behavior

Each public method bounds recipient text to 2,000 characters, requires a saved brief, and sends through the active `IEmailSender`. Unified uses the latest internal/global risk badges; Global and Internal extract embedded disclaimers before Markdown rendering. Incomplete legacy Internal Brief notices are rejected. Risk labels are normalized and rendered with encoded titles/content. Saved brief bodies are emoji-stripped before email rendering, including legacy content read from storage.
