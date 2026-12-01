# `OperationalEmailCatalogQueries`

**Source:** [`src/NocIfc.Application/Features/OperationalEmail/OperationalEmailCatalogQueries.cs`](../../../../../src/NocIfc.Application/Features/OperationalEmail/OperationalEmailCatalogQueries.cs)

## Purpose

Builds composer template/reference payloads from catalog defaults, contacts, Network Orders, sender settings, and dashboard shift text.

## Behavior

Template reads seed missing shipped defaults, overlay saved rows, derive active sender/provider/readiness, add the current Central timezone label, and expose attachment limits (5 files, 5 MiB each, 20 MiB total). Fiber Maintenance defaults include Global From in Cc; Fiber Outage ONPAGE uses Global From in Cc. Reference reads load Fiber contacts and Network Orders, with ONPAGE contacts loaded only when requested. Signature reads pass through active/inactive filtering to the store.
