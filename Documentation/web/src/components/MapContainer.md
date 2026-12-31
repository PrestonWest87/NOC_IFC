# MapContainer

**Source:** [`web/src/components/MapContainer.tsx`](../../../../web/src/components/MapContainer.tsx)

Map wrapper that waits for a non-zero layout size before rendering its children (so MapLibre/WebGL does not initialize in a hidden tab) and offers a window-fill fullscreen toggle. Used by the AIOps, Resource Allocation, Regional Grid, and Perimeter Crime maps.

## Props

| Prop | Type | Description |
|------|------|-------------|
| `height` | `string` | CSS height while not expanded (for example `"560px"` or a `clamp(...)`). |
| `children` | `ReactNode` | The map and any overlays (tooltip, legend). Overlays placed inside stay visible when expanded. |
| `weather` | `boolean` | Adds the radar, warnings, and watches toggles. Their state is provided through `MapWeatherContext`, which `ConusMap` reads to choose its weather overlays. |

## Behavior

- A `ResizeObserver` renders the children once the container has a non-zero width and height.
- The top-right toolbar is [`MapControls`](MapControls.md): **Show radar**, **Show warnings**, and **Show watches** (when `weather` is set) and **Fullscreen**.
- The weather toggles use one module-level store (`useMapWeather` / `toggleMapWeather`) through `useSyncExternalStore`. The store saves values in `localStorage` under `map-weather-layers`, so settings persist across pages, maps, and reloads in the same browser.

  The Regional Grid layer panel's warning/watch switches use the same state. Defaults are radar off, warnings on, and watches off. Maps without `weather` always show warnings by default.
- **Fullscreen** expands the container to fill the dynamic browser viewport with CSS `position: fixed` (`100dvw` × `100dvh`, z-index 1000); it is not the browser Fullscreen API. **Exit**, the Escape key, or a click on the backdrop restores it. The button reports its state with `aria-pressed`.
- While expanded, the `SystemMarquee` bands (restore/backup and severe weather) render at the top of the container, because the overlay covers the layout's copy; the map fills the space below. Children sit in an inner wrapper that is the same in both states, so toggling never remounts the map.
- Window-fill depends on no ancestor being a containing block for fixed elements. The shared `animate-page-in` and `animate-fade-in` tokens fill `backwards` only for this reason (an animation that stays in effect on `transform` or `opacity` would trap the expanded map inside the page and push its Exit button off-screen).
