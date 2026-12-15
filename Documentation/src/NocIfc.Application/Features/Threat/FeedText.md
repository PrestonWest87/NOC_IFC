# `FeedText`

**Source:** [`src/NocIfc.Application/Features/Threat/FeedText.cs`](../../../../../src/NocIfc.Application/Features/Threat/FeedText.cs)

## Purpose

Turns feed HTML into plain text for display and for AI prompts. Shared by IOC contexts ([`IocContextText`](IocContextText.md)) and cloud provider incidents.

## Behavior

`ToPlainText(string?)`:

- Drops `<script>` and `<style>` blocks, an attribute tail cut off at the start (`class="x">`), an unclosed tag at the end, then every remaining tag (each replaced by a space).
- Decodes entities after stripping, so encoded markup such as `&lt;b&gt;` stays literal text.
- Collapses whitespace and trims; `null` and empty stay as they are.

## Callers

- `IocContextText.Normalize`, which adds the `...` markers and the `Context unavailable.` fallback.
- `CloudStatusSyncClient` stores cleaned descriptions for every provider except Microsoft 365 (which keeps its own line-preserving cleanup).
- `ThreatStatusQueries.GetCloudOutagesAsync` cleans titles and descriptions on read, covering rows stored as raw feed HTML. Statuspage feeds (Atlassian, Zoom, Cisco, and others) send `<p>`, `<small>`, `<var data-var>`, and `&nbsp;` markup.

Tests: `qa/NocIfc.Application.Tests/IocContextTextTests.cs`, `qa/NocIfc.Application.Tests/ThreatStatusQueriesTests.cs`.
