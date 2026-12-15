# `NocIfc.Infrastructure/Integrations/Threat/CisaKevCatalogClient.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Threat/CisaKevCatalogClient.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Threat/CisaKevCatalogClient.cs)

## Contract

Implements `ICisaKevCatalogProvider.FetchAsync` against CISA's public Known Exploited Vulnerabilities JSON catalog. The request asks for JSON and identifies itself as `NOC-IFC/2.0`; successful response bytes are bounded to 16 MiB using both the declared length and an 8 KiB streaming loop.

## Parsing and field rules

The root must be an object with a `vulnerabilities` array. Every array item must be an object. Entries without `cveID` are skipped; string-valued fields must be JSON strings or null and are converted to plain text with `FeedText.ToPlainText`. Missing vendor, product, or vulnerability name becomes `Unknown`; missing descriptions/actions/due dates become empty strings. `dateAdded` must exactly match `yyyy-MM-dd`; malformed values fail the whole fetch. A missing date uses current UTC time. Returned `CisaKevEntry` IDs are zero because persistence assigns the local key.

HTTP failures, oversized or malformed payloads, and invalid typed fields throw to the caller. [`CisaKevSyncCommands`](../../../NocIfc.Application/Features/Threat/CisaKevSyncCommands.md) owns error reporting and transactional deduplication/persistence; this adapter does not alter the database.
