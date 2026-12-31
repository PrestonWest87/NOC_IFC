# `AuditLogQueries`

**Source:** [`src/NocIfc.Application/Features/Identity/AuditLogQueries.cs`](../../../../../src/NocIfc.Application/Features/Identity/AuditLogQueries.cs)

The query limits audit-history pages to 1–200 events and rejects non-positive cursors before it calls `IAuditLogStore`.

It validates each `AuditLogFilter` category:

- `page_views` includes `page_viewed`.
- `email` includes `operational_email_*`.
- `resources` includes `resource_*`.
- `settings` includes `scheduler_*`, `operational_settings_*`, `operational_integration_*`, `settings_*`, `facility_*`, `asset_*`, and Fiber/ONPAGE/network-order directory events.
- `account` includes every event type not claimed by another category. This keeps new event types visible when filters are added.

`actor_user_id` must be positive. Invalid values raise `ArgumentException`. The default page size is 100. `next_before_id` is the cursor for older events.
