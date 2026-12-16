# `CrewsTab.tsx`

**Source:** [`web/src/pages/fiber-incidents/CrewsTab.tsx`](../../../../../web/src/pages/fiber-incidents/CrewsTab.tsx)

Crew directory laid out like the Resource Allocation Personnel tab (shared `Toolbar` and `FilterSelect` from `resources/RecordsTabs`): search, crew-type and assignment filters, count, and a table of crew, type, company, lead, current assignment (from `/crew-identities/active-assignments`, refreshed every 15 seconds; the incident link opens its details), email, phone, and when added. Holders of `fiber.incidents.manage` add and edit through [`CrewWizard`](CrewWizard.md) and delete through the shared Personnel row actions; the server refuses to delete a crew that has ever been assigned, which shows as a toast.
