# `IAuditLogStore`

**Source:** [`src/NocIfc.Application/Abstractions/Identity/IAuditLogStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Identity/IAuditLogStore.cs)

Defines the audit read/write port and its `AuditPageView`, `AuditLogEntry`, and cursor-page records. Implementations persist a page/sub-tab view under the authenticated actor and retrieve retained `account_audit_events` in descending-ID pages.
