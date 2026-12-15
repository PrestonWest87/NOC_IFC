# `IRssFeedClient`

**Source:** [`src/NocIfc.Application/Abstractions/Threat/IRssFeedClient.cs`](../../../../../src/NocIfc.Application/Abstractions/Threat/IRssFeedClient.cs)

## Purpose

HTTP transport port used by RSS ingestion to fetch one configured feed.

## Contract

`FetchAsync` returns bounded response bytes or `null` for a failed/unusable feed and propagates caller cancellation. URL/redirect policy and the response-byte limit belong to `RssFeedClient`; parsing/scoring belongs to `RssFeedFetchCommands`.
