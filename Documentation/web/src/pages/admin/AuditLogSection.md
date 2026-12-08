# `AuditLogSection.tsx`

**Source:** [`web/src/pages/admin/AuditLogSection.tsx`](../../../../../web/src/pages/admin/AuditLogSection.tsx)

Administration → Audit Log uses `useInfiniteQuery` against `GET /audit-log`, loading 100 events at a time and following `next_before_id` for older history. Search covers actor, subject, page/tab, event type, and JSON detail. Page-view events display their page and selected tab; legacy change events get a coarse feature label from their event type. Detail JSON is collapsed and rendered as plain text. The tab is permission-filtered and the API independently requires `Tab: Settings -> Audit Log` plus the Settings & Admin page, except for administrators.
