# `RssFeedFetchCommands`

**Source:** [`src/NocIfc.Application/Features/Threat/RssFeedFetchCommands.cs`](../../../../../src/NocIfc.Application/Features/Threat/RssFeedFetchCommands.cs)

## Purpose

Fetches active RSS feeds, scores/categorizes articles, extracts eligible IOCs, persists each feed batch, and performs recent deduplication.

## Parsing and persistence

Feeds are downloaded in groups of five; prior-week links and configured keyword weights are loaded once. Responses above 8 MiB are rejected. XML parsing prohibits DTDs/external resolution; each item/Atom entry resolves a link, skips known/in-feed duplicate links, converts title and summary to plain text with [`FeedText.ToPlainText`](FeedText.md) (they are stored and shown as text), scores title plus summary, categorizes content, and extracts IOCs only for high-scoring cyber articles. Each successful feed batch is persisted before proceeding to later feeds, limiting cross-feed candidate accumulation; final near-title dedup covers the last 24 hours.
