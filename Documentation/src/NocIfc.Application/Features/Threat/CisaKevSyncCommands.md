# `CisaKevSyncCommands`

**Source:** [`src/NocIfc.Application/Features/Threat/CisaKevSyncCommands.cs`](../../../../../src/NocIfc.Application/Features/Threat/CisaKevSyncCommands.cs)

## Purpose

Runs one full CISA catalog fetch and inserts entries that are not already stored.

## Contract

`ExecuteAsync` awaits `ICisaKevCatalogProvider.FetchAsync`, passes the returned catalog to `ICisaKevStore.InsertMissingAsync`, and returns the inserted-row count. When configured, the command also records attempt/success/item counts or a bounded provider/transport failure in `IThreatSourceSyncStore` under the fixed `cisa_kev` key. HTTP/schema validation is owned by the catalog client; duplicate detection and transactional persistence are owned by the store.
