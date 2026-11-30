# `IArticleContentFetcher`

**Source:** [`src/NocIfc.Application/Abstractions/Threat/IArticleContentFetcher.cs`](../../../../../src/NocIfc.Application/Abstractions/Threat/IArticleContentFetcher.cs)

## Purpose

Fetches and extracts readable text for one public article URL during enrichment.

## Contract

`FetchAndExtractAsync` returns extracted text or `null` for an unusable/non-public response and accepts cancellation. Public-address checks, redirect validation, media filtering, response bounds, and HTML extraction are implemented by `PublicArticleContentClient`.
