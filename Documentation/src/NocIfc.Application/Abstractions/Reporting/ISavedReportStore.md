# `ISavedReportStore`

**Source:** [`src/NocIfc.Application/Abstractions/Reporting/ISavedReportStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Reporting/ISavedReportStore.cs)

## Purpose

Persistence port for custom reports saved to the shared report library.

## Contract

The store lists entries, saves title/author/content with a UTC creation time, and deletes by report ID. Permission, input-size, ownership, and ordering rules belong to reporting application commands and API filters.
