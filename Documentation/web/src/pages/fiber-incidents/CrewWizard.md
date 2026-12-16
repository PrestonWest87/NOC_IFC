# `CrewWizard.tsx`

**Source:** [`web/src/pages/fiber-incidents/CrewWizard.tsx`](../../../../../web/src/pages/fiber-incidents/CrewWizard.tsx)

Three-step crew creation wizard (crew, contact, review) posting to `/fiber-incidents/crew-identities`. Each step renders only its own fields, so browser required/format checks gate Next; contractors need a company. Nothing is saved until **Create crew**. With an `editing` crew it prefills, saves with `PUT`, and notes that existing incident assignments keep their snapshot. Used by the Crews tab and by **New crew** in [`IncidentManagementPanel`](IncidentManagementPanel.md), which selects the new crew for assignment.
