# Component: `web/src/components/AiOffState.tsx`

**Source:** [`web/src/components/AiOffState.tsx`](../../../../web/src/components/AiOffState.tsx)

`AiOffState({ inline?, className? })` is the one placeholder shown wherever AI-generated content would appear while AI is turned off. The default form is an `EmptyState` ("AI is disabled"); `inline` renders a one-line dashed `role="status"` note that fits inside a form or detail pane. Pages decide when to show it from `useIntegrations().ai` in [`useSystemStatus`](../hooks/useSystemStatus.md); content generated earlier stays visible instead. The list of places that use it is in [Frontend](../../../architecture/FRONTEND.md).
