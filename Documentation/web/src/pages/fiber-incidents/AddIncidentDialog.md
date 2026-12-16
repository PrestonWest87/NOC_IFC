# `AddIncidentDialog.tsx`

**Source:** [`web/src/pages/fiber-incidents/AddIncidentDialog.tsx`](../../../../../web/src/pages/fiber-incidents/AddIncidentDialog.tsx)

Headless UI dialog for initial incident fields, optional selected circuit rows, contact method, and repeatable initial AECC/contractor crews. Local `datetime-local` input is converted to an explicit UTC ISO timestamp before posting; server validation errors leave the form open with entered values intact.
