# `FiberRouteEndpointPicker.tsx`

**Source:** [`web/src/pages/fiber-incidents/FiberRouteEndpointPicker.tsx`](../../../../../web/src/pages/fiber-incidents/FiberRouteEndpointPicker.tsx)

Start/end station inputs with a [`FiberNetworkMap`](FiberNetworkMap.md) picker, used by [`AddIncidentDialog`](AddIncidentDialog.md) (`layout="wide"`, map open from the start) and [`IncidentManagementPanel`](IncidentManagementPanel.md) (map opens on **Pick on map** or **Show map**). One endpoint is always the active pick target; clicking a splice or handhole fills it and, if the other endpoint is empty, makes that one active. **Pick on map** beside a field makes it the target. The map opens at a statewide view (zoom 6.3), keeps picking-size points at that zoom. Scrolling over the map zooms it, also in fullscreen; MapLibre consumes the wheel event, so the dialog scrolls only from outside the map.

When both IDs are set and unchanged for 400 ms, the picker calls `GET /fiber-incidents/route-preview`. It shows one of these results under the fields:

- `READY`: span count and length;
- `INVALID`: the server's reason, in an element with `role="alert"`;
- `UNVERIFIED`: the source cannot confirm the route, so the incident will be pending.

A `READY` route is highlighted on the map with Start/End markers, and the camera frames it. `onRouteCheck` reports the result so the host form can stop on an `INVALID` route. `startError`/`endError` display host-form field errors.
