# `IncidentManagementPanel.tsx`

**Source:** [`web/src/pages/fiber-incidents/IncidentManagementPanel.tsx`](../../../../../web/src/pages/fiber-incidents/IncidentManagementPanel.tsx)

Manage-action panel for crew assignment (**New crew** opens [`CrewWizard`](CrewWizard.md) and selects the created crew), one milestone at a time, connected-route requests, splice-range restoration, and append-only timeline notes. Mutations use server-returned incident snapshots to refresh the detail/active-board cache; body/recipient data stays out of global audit details.
