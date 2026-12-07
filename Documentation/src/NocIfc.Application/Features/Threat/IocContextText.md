# `IocContextText`

**Source:** [`src/NocIfc.Application/Features/Threat/IocContextText.cs`](../../../../../src/NocIfc.Application/Features/Threat/IocContextText.cs)

## Purpose

Turns an IOC context snippet into plain text. `EnterpriseIocExtractor` scans raw article HTML so it can find URLs inside `href` attributes, which means the 45-character context window can contain tags, a tag cut off at either edge, and HTML entities.

## Behavior

`Normalize(string?)`:

- Keeps leading and trailing `...` markers.
- Cleans the text between the markers with [`FeedText.ToPlainText`](FeedText.md): drops script/style blocks, cut-off and complete tags, decodes entities after stripping, and collapses whitespace.
- A snippet with no text left becomes `Context unavailable.`; `null` stays `null`.

## Callers

- `EnterpriseIocExtractor` stores normalized contexts.
- `ThreatHuntingQueries.GetIocsAsync` (IOC matrix) and `ThreatArticleQueries.GetDetailAsync` (article detail IOCs) normalize on read, covering rows stored before normalization existed.

Tests: `qa/NocIfc.Application.Tests/IocContextTextTests.cs`.
