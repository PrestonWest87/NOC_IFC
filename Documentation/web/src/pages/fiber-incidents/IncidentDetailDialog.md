# `IncidentDetailDialog.tsx`

**Source:** [`web/src/pages/fiber-incidents/IncidentDetailDialog.tsx`](../../../../../web/src/pages/fiber-incidents/IncidentDetailDialog.tsx)

Loads one persisted incident snapshot on demand. A figure strip shows status and age, affected/restored fiber in miles/kilometers, and counted crews.

The dialog also shows endpoints, contact, circuits, and company/type group counts. Its collapsible Affected spans list has 25 rows per page. Groups include retained roster names, each primary lead contact, and Central-time milestones. The dialog ends with the timeline, factual closure brief/reason, and artifact state.

Users with `fiber.incidents.manage` can add configured Network Orders/Circuits to an active incident. Each addition is saved as a snapshot, and the dialog refreshes from the saved response. Group/restoration controls and company-group email tools need their separate action grants.

After a detail mutation, the page cancels any older in-flight read, applies the server-returned snapshot, and invalidates/refetches the exact detail query. New damage then appears in Affected spans while the dialog stays open. Ready KMZ downloads use `no-store`; retry requires the Close action grant.
