# `AuditLogQueries`

**Source:** [`src/NocIfc.Application/Features/Identity/AuditLogQueries.cs`](../../../../../src/NocIfc.Application/Features/Identity/AuditLogQueries.cs)

Bounds audit-history pages to 1–200 events and rejects non-positive cursors before delegating to `IAuditLogStore`. It also validates the `AuditLogFilter`: each category must be one of `page_views` (`page_viewed`), `email` (`operational_email_*`), `resources` (`resource_*`), `settings` (`scheduler_*`, `operational_settings_*`, `operational_integration_*`, `settings_*`, `facility_*`, `asset_*`, and the Fiber/ONPAGE/network-order directory events), and `account`, which holds every event type no other category claims so a new event type is never hidden by a filter, and `actor_user_id` must be positive. An invalid value raises `ArgumentException`. The default page size is 100; `next_before_id` provides the cursor for older events.
