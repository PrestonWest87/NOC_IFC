# `NocIfc.Infrastructure/Integrations/Threat/RssFeedClient.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Threat/RssFeedClient.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Threat/RssFeedClient.cs)

## Contract and request behavior

`RssFeedClient` implements `IRssFeedClient.FetchAsync(url, cancellationToken)` and returns the raw feed bytes for application-layer parsing. Blank URLs return `null`. Nonblank URLs are fetched with a browser-like User-Agent, HTML/XML-oriented Accept headers, and `ResponseHeadersRead` so the body is not buffered without bounds by `HttpClient`.

## Bounds and failures

Both declared and streamed response size are capped at 8 MiB. Non-success HTTP responses, oversized bodies, network failures, and parse-independent request errors return `null` so one broken feed does not stop ingestion of other feeds. Cancellation requested by the caller is rethrown. The client does not validate the URL's resolved IP addresses or redirects here; feed URL configuration and the configured `HttpClient` handler are separate boundaries from the stricter article-content fetcher.

## Call chain

[`RssFeedFetchCommands`](../../../NocIfc.Application/Features/Threat/RssFeedFetchCommands.md) requests each configured feed, parses returned bytes, applies scoring/categorization/IOC extraction, and persists records through `IRssIngestionStore`.
