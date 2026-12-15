# `FiberIncidentPage.tsx`

**Source:** [`web/src/pages/FiberIncidentPage.tsx`](../../../../web/src/pages/FiberIncidentPage.tsx)

Route component for the protected Fiber Incident Console. It URL-backs Active Incidents/Incident History, polls `/fiber-incidents/active-board` every 3 seconds, rotates/manual-selects the focused incident, gates create/close controls by action permission, and invalidates the board/history queries after mutations.

Active cards preserve unknown length as incomplete and show measured miles/kilometers, deployed crews, restoration percentage, route state, and Central timestamps. History pages closed incidents with an ID cursor and opens the same snapshot/detail dialog.
