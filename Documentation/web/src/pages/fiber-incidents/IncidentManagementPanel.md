# `IncidentManagementPanel.tsx`

**Source:** [`web/src/pages/fiber-incidents/IncidentManagementPanel.tsx`](../../../../../web/src/pages/fiber-incidents/IncidentManagementPanel.tsx)

Manage-action panel for counted company/crew-type groups: each group can edit its crew count and one or more leads and record one server-timestamped milestone at a time. Released is terminal, does not require Work completed, and locks further group edits/milestones. Connected-route requests use [`FiberRouteEndpointPicker`](FiberRouteEndpointPicker.md); missing or identical endpoints and an INVALID preview stop the request with field errors. The panel also supports splice-range restoration between points on the chosen route and append-only timeline notes. Mutations use server-returned incident snapshots and invalidate the detail/active-board cache, so newly added damage appears in Affected spans without reopening the dialog; body/recipient data stays out of global audit details.
