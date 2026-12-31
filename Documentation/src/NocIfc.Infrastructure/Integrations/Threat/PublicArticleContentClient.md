# `NocIfc.Infrastructure/Integrations/Threat/PublicArticleContentClient.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Threat/PublicArticleContentClient.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Threat/PublicArticleContentClient.cs)

## Purpose

Implements `IArticleContentFetcher` for full-text enrichment of public article links. It owns a dedicated `HttpClient`, disables proxy/automatic redirects, and resolves destinations through `ConnectToPublicAddressAsync` rather than trusting DNS validation performed only before a request.

## URL and network policy

`IsAllowedUri`/`TryAllowedUri` accept absolute HTTP or HTTPS URLs on their default ports only, with no user-info, localhost/`.localhost`/`.local` hostnames, or literal non-public IP. The socket callback resolves the host and rejects the whole resolution if any answer is private, loopback, link-local, multicast, reserved, or otherwise outside the code's public-address ranges, reducing DNS-rebinding/SSRF paths. Redirects are manual and limited to three; every target is revalidated and re-resolved before connecting.

## Fetch and extraction

Requests use a ten-second timeout and the `NOC-Fusion/2.0` User-Agent. The client reads only successful `text/*` or `application/xhtml+xml` responses. It caps both `Content-Length` and streaming reads at 5 MiB.

Extraction chooses the longest `<article>` element, or the longest `<main>` if there is no article, or the whole page if neither exists. It removes common non-content elements (`script`, `style`, `nav`, `aside`, and others) and remaining tags. It decodes HTML entities, removes private-use icon-font glyphs, normalizes whitespace, and truncates output to 200,000 characters.

This lightweight regex extraction is not a full DOM/article parser. The source has a `shortcut:` comment describing that limitation.

Caller cancellation propagates; disallowed URLs, redirects, content types, network errors, and empty extracted text produce `null` or a failed enrichment through the calling feature. `Dispose` releases the dedicated client/handler.

## Call chain

[`ArticleEnrichmentCommands`](../../../NocIfc.Application/Features/Threat/ArticleEnrichmentCommands.md) selects bounded candidates and persists successful extracted text through `IArticleEnrichmentStore`.
