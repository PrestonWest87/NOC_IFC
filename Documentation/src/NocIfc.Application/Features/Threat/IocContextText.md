# `IocContextText`

**Source:** [`src/NocIfc.Application/Features/Threat/IocContextText.cs`](../../../../../src/NocIfc.Application/Features/Threat/IocContextText.cs)

## Purpose

Turns an IOC context snippet into plain text. `EnterpriseIocExtractor` scans raw article HTML so it can find URLs inside `href` attributes, which means the 45-character context window can contain tags, a tag cut off at either edge, and HTML entities.

## Behavior

`Normalize(string?)`:

- Keeps leading and trailing `...` markers.
- Drops `<script>` and `<style>` blocks, an attribute tail cut off at the start (`class="x">`), an unclosed tag at the end, then every remaining tag.
- Decodes entities after stripping, so encoded markup such as `&lt;b&gt;` stays literal text.
- Collapses whitespace; a snippet with no text left becomes `Context unavailable.`; `null` stays `null`.

## Callers

- `EnterpriseIocExtractor` stores normalized contexts.
- `ThreatHuntingQueries.GetIocsAsync` (IOC matrix) and `ThreatArticleQueries.GetDetailAsync` (article detail IOCs) normalize on read, covering rows stored before normalization existed.

Tests: `qa/NocIfc.Application.Tests/IocContextTextTests.cs`.
