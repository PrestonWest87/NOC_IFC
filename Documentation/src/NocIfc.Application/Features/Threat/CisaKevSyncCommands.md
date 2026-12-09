# `CisaKevSyncCommands`

**Source:** [`src/NocIfc.Application/Features/Threat/CisaKevSyncCommands.cs`](../../../../../src/NocIfc.Application/Features/Threat/CisaKevSyncCommands.cs)

## Purpose

Runs one full CISA catalog fetch and inserts recent entries that are not already stored.

## Contract

`ExecuteAsync` awaits `ICisaKevCatalogProvider.FetchAsync`, keeps entries added within `RetentionDays` (7) or without a date, passes them to `ICisaKevStore.InsertMissingAsync`, and returns the inserted-row count. Older entries are skipped because the retention job, which uses the same `RetentionDays`, would delete them within the hour; inserting them only churned the table. HTTP/schema validation is owned by the catalog client; duplicate detection and transactional persistence are owned by the store.
