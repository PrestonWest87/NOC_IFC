# `SqliteAuditLogStore`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAuditLogStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAuditLogStore.cs)

Writes validated `page_viewed` events to `account_audit_events` with the server-authenticated actor and page/route/tab metadata. Reads newest-first using an ID cursor, filtered by actor and by any of the selected categories (OR). Category prefixes are bound as parameters and matched with `instr(event_type, prefix) = 1` rather than `LIKE`, because `_` in the prefixes would be a `LIKE` wildcard; `account` is `NOT` the union of the other categories' prefixes. It joins actor and subject names from `users`, and fetches one extra row to determine whether another page exists. Change-event details remain the curated JSON written by the existing feature stores.
