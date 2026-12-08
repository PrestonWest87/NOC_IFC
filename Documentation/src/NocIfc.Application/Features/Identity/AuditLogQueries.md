# `AuditLogQueries`

**Source:** [`src/NocIfc.Application/Features/Identity/AuditLogQueries.cs`](../../../../../src/NocIfc.Application/Features/Identity/AuditLogQueries.cs)

Bounds audit-history pages to 1–200 events and rejects non-positive cursors before delegating to `IAuditLogStore`. The default page size is 100; `next_before_id` provides the cursor for older events.
