# `IncidentDetailDialog.tsx`

**Source:** [`web/src/pages/fiber-incidents/IncidentDetailDialog.tsx`](../../../../../web/src/pages/fiber-incidents/IncidentDetailDialog.tsx)

Loads one persisted incident snapshot on demand and opens with a figure strip (status and age, affected and restored fiber in miles/kilometers, counted crews), then shows endpoints, contact, circuits, a collapsible Affected spans list with 25 rows per page, company/type group counts and leads with Central-time milestones, timeline, factual closure brief/reason, and artifact state. The user sees group/restoration controls or company-group email tools only when holding their separate action grant. Detail mutations cancel an older in-flight read, apply the server-returned snapshot immediately, and invalidate/refetch the exact detail query; new damage therefore appears in Affected spans while the dialog remains open. Ready KMZ downloads are no-store; retry is Close-action gated.
