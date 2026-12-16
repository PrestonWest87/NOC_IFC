# `FiberNetworkMap.tsx`

**Source:** [`web/src/pages/fiber-incidents/FiberNetworkMap.tsx`](../../../../../web/src/pages/fiber-incidents/FiberNetworkMap.tsx)

Viewport reporter requests only the current WGS 84 bbox from `/fiber-incidents/network-layer`; the shared `ConusMap` gets the page-only roadless style and background control. Returned network geometry is a separate base layer; saved incident span snapshots remain distinct pickable overlays colored by repair state. Invalid saved GeoJSON is omitted, never replaced with an inferred path.
