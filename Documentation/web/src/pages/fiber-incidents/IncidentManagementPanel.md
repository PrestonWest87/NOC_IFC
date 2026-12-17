# `IncidentManagementPanel.tsx`

**Source:** [`web/src/pages/fiber-incidents/IncidentManagementPanel.tsx`](../../../../../web/src/pages/fiber-incidents/IncidentManagementPanel.tsx)

Manage-action panel for crew assignment (**New crew** opens [`CrewWizard`](CrewWizard.md) and selects the created crew), one milestone at a time, connected-route requests (through [`FiberRouteEndpointPicker`](FiberRouteEndpointPicker.md); missing or identical endpoints and an INVALID route preview stop the request with field errors), splice-range restoration between any splice point or handhole on the chosen route (missing range ends are flagged under their fields), and append-only timeline notes. Mutations use server-returned incident snapshots to refresh the detail/active-board cache; body/recipient data stays out of global audit details.
