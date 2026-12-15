# `IAuditLogStore`

**Source:** [`src/NocIfc.Application/Abstractions/Identity/IAuditLogStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Identity/IAuditLogStore.cs)

Defines the audit read/write port and its `AuditPageView`, `AuditLogEntry`, and cursor-page records, plus `AuditLogFilter(Categories, ActorUserId)`. `AuditLogFilter.CategoryPrefixes` maps each category to event-type prefixes; `account` is the complement of all of them. An empty category list means every category; `AuditLogFilter.All` is the unfiltered filter. Implementations persist a page/sub-tab view under the authenticated actor and retrieve retained `account_audit_events` in descending-ID pages.
