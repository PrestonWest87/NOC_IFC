# `RssFeedFetchCommands`

**Source:** [`src/NocIfc.Application/Features/Threat/RssFeedFetchCommands.cs`](../../../../../src/NocIfc.Application/Features/Threat/RssFeedFetchCommands.cs)

## Purpose

Fetches active RSS feeds, calculates contextual score assessments, extracts eligible IOCs, persists each feed batch, records source freshness, and assigns non-destructive cross-feed event groups.

## Parsing and persistence

Feeds are downloaded in groups of five; prior-week links and configured keyword weights are loaded once. Responses above 8 MiB are rejected. XML parsing prohibits DTDs/external resolution; each item/Atom entry resolves a link, skips known/in-feed duplicate links, converts title and summary to plain text with [`FeedText.ToPlainText`](FeedText.md), then scores bounded text with `ArticleScorer`, categorizes content, and extracts IOCs only for scored high-priority cyber articles. An individual scoring failure remains an accepted `unscored` article and does not stop other items. Each successful feed batch is persisted before proceeding to later feeds. Feed-level success, empty results, and bounded failure kinds are recorded in `IThreatSourceSyncStore`; after fetching, recent articles are grouped by shared CVE or qualifying same-category title similarity without deleting group members. Final near-title dedup covers the last 24 hours.
