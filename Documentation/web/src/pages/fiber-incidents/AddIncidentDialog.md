# `AddIncidentDialog.tsx`

**Source:** [`web/src/pages/fiber-incidents/AddIncidentDialog.tsx`](../../../../../web/src/pages/fiber-incidents/AddIncidentDialog.tsx)

Five-step wizard (outage endpoints, on-site contact, circuits, crews, review) in the shared Headless UI dialog, following the role wizard's step list and Back/Next footer. Each step renders only its own fields, so browser required/format checks plus the start-time and phone-or-email checks gate Next; Enter advances. Circuits use `SearchableMultiSelect`; crews are optional and repeatable AECC/contractor rows. Nothing is posted until **Create incident** on the review step. Local `datetime-local` input is converted to an explicit UTC ISO timestamp before posting; server validation errors leave the form open with entered values intact.
