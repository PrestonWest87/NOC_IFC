# `CompaniesTab.tsx`

**Source:** [`web/src/pages/fiber-incidents/CompaniesTab.tsx`](../../../../../web/src/pages/fiber-incidents/CompaniesTab.tsx)

Companies & Crew Types configuration tab. It lists company/type names and reusable crew lead contacts and allows users with `fiber.incidents.manage` to add, edit, and delete configuration subject to server-side reference checks. Lead name is optional; at least one valid phone number or single email address is required. The client mirrors server validation and shows errors beside the affected field, including server-returned field errors. Incident-specific crew counts, individual lead names, and milestones remain on each incident group.
