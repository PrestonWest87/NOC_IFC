# `ICisaKevCatalogProvider`

**Source:** [`src/NocIfc.Application/Abstractions/Threat/ICisaKevCatalogProvider.cs`](../../../../../src/NocIfc.Application/Abstractions/Threat/ICisaKevCatalogProvider.cs)

## Purpose

Fetches the CISA Known Exploited Vulnerabilities catalog from its external source.

## Contract

`FetchAsync` returns validated catalog records or throws on invalid/oversized provider responses. HTTP behavior and JSON bounds are implemented by `CisaKevCatalogClient`; SQLite upsert/dedupe is a separate `ICisaKevStore` concern.
