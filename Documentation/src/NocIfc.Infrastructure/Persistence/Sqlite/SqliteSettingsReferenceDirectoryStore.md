# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteSettingsReferenceDirectoryStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteSettingsReferenceDirectoryStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteSettingsReferenceDirectoryStore.cs)

## Directories

Implements `ISettingsReferenceDirectoryStore` for three ordered reference tables:

- `GetFiberAsync` reads Fiber contact name/company/email/optional phone ordered by `sort_order, id`.
- `GetOnpageAsync` reads ONPAGE department/email in the same display order.
- `GetNetworkOrdersAsync` reads A/Z locations, circuit/network-order ID, company, association IDs, and order. Association IDs are JSON string arrays; SQL NULL/JSON null becomes an empty list, while malformed JSON propagates as a parse error.

Each `Replace*Async` deletes and reinserts the complete supplied directory in one transaction, assigning `sort_order` from input position. Network-order associations are serialized as JSON; reciprocal-link and record-field validation belong to `SettingsReferenceDirectoryCommands` before the write.

## Audit behavior

The shared replacement helper writes an `account_audit_events` row in the same transaction. Audit detail records only `row_count` and event type; recipient/contact values are intentionally excluded. The table name and insert statement are internal constants at each call site, not arbitrary API input. After commit, the method reloads and returns the persisted ordered records.
