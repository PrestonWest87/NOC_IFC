# `FiberNetworkMap.tsx`

**Source:** [`web/src/pages/fiber-incidents/FiberNetworkMap.tsx`](../../../../../web/src/pages/fiber-incidents/FiberNetworkMap.tsx)

The viewport reporter requests only the current WGS 84 bounding box from `/fiber-incidents/network-layer`. The shared `ConusMap` uses the page-only roadless style.

While a new viewport loads, `keepPreviousData` keeps the previous network on screen, so panning does not blank the map. Only the first load shows a loading notice. On the Fiber Incident Console board, `weather` adds the shared radar, warnings, and watches toggles. The endpoint picker does not set `weather`. The zoom hint and loading/error notices sit at the bottom right, away from the toolbar.

Hovering over a saved span shows its name, incident, length, and state in the shared operational-map tooltip.

Returned network geometry is a separate base layer:

- splices are cyan;
- handholes are amber;
- in-service cables are light blue;
- proposed or disabled cables are slate.

The server's mapped `kind` styles points; its `inService` flag styles cables. The page does not hard-code source codes. `NETWORK_COLORS` feeds both the layer and legend. `NETWORK_SIZES` sets pixel sizes by zoom:

- statewide (below 8.5): light trace, equally small points, no outlines;
- regional (8.5 to 11): larger markers and outlines;
- local (11 and above): full-size markers and 3 px cables.

Station-ID labels show one label per roughly 90 px screen cell at each whole zoom level. Hovering shows every ID.

The legend lists network symbols and incident restoration colors. Saved incident span snapshots remain separate, pickable overlays. Their colors show incident restoration status: unrepaired is red, in progress (some spans restored) is yellow, and fully restored is green. The tooltip also shows the hovered span's own damaged/restored state so it does not conflict with the incident status.

Invalid saved GeoJSON is omitted. The map never replaces it with an inferred path.
