# `FiberIncidentPage.tsx`

**Source:** [`web/src/pages/FiberIncidentPage.tsx`](../../../../web/src/pages/FiberIncidentPage.tsx)

Route component for the protected Fiber Incident Console. It URL-backs Active Incidents/Incident History/Crews, polls `/fiber-incidents/active-board` every 3 seconds, rotates/manual-selects the focused incident, gates create/close controls by action permission, and invalidates the board/history queries after mutations.

The Active tab follows the AIOps and Resource Allocation boards: an icon figure strip (active incidents, affected fiber in miles with kilometers and unique span count, deployed crews, dispatched/incomplete), the full-width map, then a card grid of active incidents. Cards preserve unknown length as incomplete (≥) and show measured miles/kilometers, age, deployed crews, a restoration bar, and non-ready source state; each has Details, **Brief** ([`IncidentBriefDialog`](fiber-incidents/IncidentBriefDialog.md)), and Close. The Crews tab is [`CrewsTab`](fiber-incidents/CrewsTab.md). History pages closed incidents with an ID cursor and opens the same snapshot/detail dialog.
