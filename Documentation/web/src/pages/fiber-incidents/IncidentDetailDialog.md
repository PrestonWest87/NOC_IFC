# `IncidentDetailDialog.tsx`

**Source:** [`web/src/pages/fiber-incidents/IncidentDetailDialog.tsx`](../../../../../web/src/pages/fiber-incidents/IncidentDetailDialog.tsx)

Loads one persisted incident snapshot on demand and opens with a figure strip (status and age, affected and restored fiber in miles/kilometers, counted crews), then shows endpoints, contact, circuits, the Affected spans list, company/type group counts and leads with Central-time milestones, timeline, closure brief/reason, and artifact state. The user sees group/restoration controls or company-group email tools only when holding their separate action grant. Group and route mutations place the server-returned detail in the React Query cache and invalidate it for a fresh read; new damage therefore appears in Affected spans while the dialog remains open. Ready KMZ downloads are no-store; retry is Close-action gated.
