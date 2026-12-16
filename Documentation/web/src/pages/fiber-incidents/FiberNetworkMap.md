# `FiberNetworkMap.tsx`

**Source:** [`web/src/pages/fiber-incidents/FiberNetworkMap.tsx`](../../../../../web/src/pages/fiber-incidents/FiberNetworkMap.tsx)

Viewport reporter requests only the current WGS 84 bbox from `/fiber-incidents/network-layer`; the shared `ConusMap` gets the page-only roadless style. Hovering a saved span shows its name, incident, length, and state in the same tooltip style as the other operational maps; the legend matches theirs. Returned network geometry is a separate base layer; saved incident span snapshots remain distinct pickable overlays, colored by their incident's restoration status: unrepaired red, in progress yellow (some spans restored), fully restored green. The tooltip adds the hovered span's own damaged/restored state so the two never read as conflicting. Invalid saved GeoJSON is omitted, never replaced with an inferred path.
