# MapControls

**Source:** [`web/src/components/MapControls.tsx`](../../../../web/src/components/MapControls.tsx)

Top-right map toolbar rendered by [`MapContainer`](MapContainer.md), so every operational map gets the same controls: an optional **Show radar / Hide radar** toggle and **Fullscreen / Exit**. Both buttons report their state with `aria-pressed`.

## Props

| Prop | Type | Description |
|------|------|-------------|
| `radar` | `{ on: boolean; onToggle: () => void }` (optional) | Shows the radar toggle. |
| `expanded` | `boolean` | Whether the map fills the window. |
| `onToggleExpanded` | `() => void` | Toggles window-fill. |

Pages enable radar with `<MapContainer radar>`: the AIOps RCA board, Resource Allocation, the Regional Grid geospatial overlay, and the Threat Telemetry crime map.
