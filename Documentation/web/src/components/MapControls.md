# MapControls

**Source:** [`web/src/components/MapControls.tsx`](../../../../web/src/components/MapControls.tsx)

Top-right map toolbar rendered by [`MapContainer`](MapContainer.md), so every operational map gets the same controls: optional **Show/Hide radar**, **Show/Hide warnings**, and **Show/Hide watches** toggles and **Fullscreen / Exit**. Every button reports their state with `aria-pressed`.

## Props

| Prop | Type | Description |
|------|------|-------------|
| `weather` | `{ on: MapWeather; onToggle: (key) => void }` (optional) | Shows the radar, warnings, and watches toggles. |
| `expanded` | `boolean` | Whether the map fills the window. |
| `onToggleExpanded` | `() => void` | Toggles window-fill. |

Pages enable the weather toggles with `<MapContainer weather>`: the AIOps RCA board, Resource Allocation, the Regional Grid geospatial overlay, and the Threat Telemetry crime map. The toolbar wraps onto a second row on narrow maps and stays clear of the zoom buttons.
