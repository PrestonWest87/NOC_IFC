# `CisaKevSyncCommands`

**Source:** [`src/NocIfc.Application/Features/Threat/CisaKevSyncCommands.cs`](../../../../../src/NocIfc.Application/Features/Threat/CisaKevSyncCommands.cs)

## Purpose

Runs one full CISA catalog fetch and inserts entries that are not already stored.

## Contract

`ExecuteAsync` awaits `ICisaKevCatalogProvider.FetchAsync`, passes the returned catalog to `ICisaKevStore.InsertMissingAsync`, and returns the inserted-row count. HTTP/schema validation is owned by the catalog client; duplicate detection and transactional persistence are owned by the store.
