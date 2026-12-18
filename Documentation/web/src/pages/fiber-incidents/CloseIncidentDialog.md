# `CloseIncidentDialog.tsx`

**Source:** [`web/src/pages/fiber-incidents/CloseIncidentDialog.tsx`](../../../../../web/src/pages/fiber-incidents/CloseIncidentDialog.tsx)

Close-action dialog that requires explicit unresolved-work confirmation and a bounded reason when active span overlays remain damaged. Successful closure returns the closed archive and the background AI brief generation ID; the parent stores that ID in the per-incident session key, then invalidates active/history data. Source, AI, or KMZ failure is shown without undoing closure.
