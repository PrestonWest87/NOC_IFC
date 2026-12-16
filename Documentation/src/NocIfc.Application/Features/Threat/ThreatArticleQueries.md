# `ThreatArticleQueries`

**Source:** [`src/NocIfc.Application/Features/Threat/ThreatArticleQueries.cs`](../../../../../src/NocIfc.Application/Features/Threat/ThreatArticleQueries.cs)

## Purpose

Validates article browse/detail/mutation requests before calling the article store.

## Bounds

Categories are `live`, `pinned`, `low`, `search`, or `unscored`; unscored includes legacy and explicitly unscored rows without asserting a new-method band. Page is positive; page size 5–100; minimum score is nonnegative; live limit 1–100 and uses a one-day cutoff. `GetDetailAsync` cleans each IOC's stored context with [`IocContextText.Normalize`](IocContextText.md) before returning it. By-ID lookup accepts at most 100 positive IDs and de-duplicates them. BLUF writes cap content at 200,000 characters; score boosts must be 1–100.
