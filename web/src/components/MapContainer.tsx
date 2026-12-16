import { createContext, useState, useCallback, useEffect, useRef, useSyncExternalStore, type ReactNode } from "react";
import { SystemMarquee } from "./SystemMarquee";
import { MapControls } from "./MapControls";

/** Weather overlays `ConusMap` draws: radar tiles and the shared NWS warning/watch polygons. */
export type MapWeather = { radar: boolean; warnings: boolean; watches: boolean };

// Maps without the weather controls keep the always-on warnings they had before the toggles existed.
const DEFAULT_WEATHER: MapWeather = { radar: false, warnings: true, watches: false };
const WEATHER_KEY = "map-weather-layers";

/** The weather toggles as last left in this browser, shared by every map so they carry across pages. */
function savedWeather(): MapWeather {
  try {
    const saved = JSON.parse(localStorage.getItem(WEATHER_KEY) || "{}") as Partial<MapWeather>;
    return { radar: saved.radar === true, warnings: saved.warnings !== false, watches: saved.watches === true };
  } catch {
    return DEFAULT_WEATHER;
  }
}

// One state for every map and the Regional Grid layer panel, so a toggle anywhere shows everywhere.
let currentWeather = savedWeather();
const weatherListeners = new Set<() => void>();
const subscribeWeather = (listener: () => void) => { weatherListeners.add(listener); return () => { weatherListeners.delete(listener); }; };

export function toggleMapWeather(key: keyof MapWeather) {
  currentWeather = { ...currentWeather, [key]: !currentWeather[key] };
  localStorage.setItem(WEATHER_KEY, JSON.stringify(currentWeather));
  weatherListeners.forEach(listener => listener());
}

/** The shared, remembered weather toggles; change them with `toggleMapWeather`. */
export const useMapWeather = () => useSyncExternalStore(subscribeWeather, () => currentWeather);

/** The enclosing `MapContainer`'s weather toggles; `ConusMap` reads them to choose its overlays. */
export const MapWeatherContext = createContext<MapWeather>(DEFAULT_WEATHER);

/** Layout contract for a map that may expand to fill the browser window. */
interface MapContainerProps {
  height: string;
  children: ReactNode;
  /** Offer the remembered radar, warnings, and watches toggles. */
  weather?: boolean;
}

/** Wait for non-zero map dimensions and provide CSS window-fill expansion. */
export function MapContainer({ height, children, weather = false }: MapContainerProps) {
  const ref = useRef<HTMLDivElement>(null);
  const [ready, setReady] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const weatherOn = useMapWeather();

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (el.offsetHeight > 0 && el.offsetWidth > 0) {
      setReady(true);
      return;
    }
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        if (entry.contentRect.height > 0 && entry.contentRect.width > 0) {
          setReady(true);
          ro.disconnect();
        }
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const toggleFs = useCallback(() => {
    setExpanded((p) => !p);
  }, []);

  // Escape leaves window-fill, like native fullscreen.
  useEffect(() => {
    if (!expanded) return;
    const onKey = (event: KeyboardEvent) => { if (event.key === "Escape") setExpanded(false); };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [expanded]);

  return (
    <div ref={ref} style={{
      background: "var(--bg-card)",
      borderRadius: expanded ? 0 : "var(--radius-md)",
      boxShadow: "var(--shadow-sm)",
      border: expanded ? "none" : "1px solid var(--border-primary)",
      padding: 0,
      overflow: "hidden",
      height: expanded ? "100dvh" : height,
      width: expanded ? "100dvw" : "100%",
      position: expanded ? "fixed" as const : "relative",
      top: expanded ? 0 : undefined,
      left: expanded ? 0 : undefined,
      zIndex: expanded ? 1000 : undefined,
      minHeight: 300,
      display: "flex",
      flexDirection: "column",
    }}>
      {expanded && (
        <div style={{
          position: "fixed", inset: 0, background: "rgba(0,0,0,0.5)", zIndex: -1,
        }} onClick={() => setExpanded(false)} />
      )}
      {/* The layout's backup/restore band sits under the window-fill overlay, so repeat it here. */}
      {expanded && <SystemMarquee />}
      <div style={{ position: "relative", flex: 1, minHeight: 0 }}>
      <MapControls expanded={expanded} onToggleExpanded={toggleFs}
        weather={weather ? { on: weatherOn, onToggle: toggleMapWeather } : undefined} />
      <MapWeatherContext.Provider value={weather ? weatherOn : DEFAULT_WEATHER}>{ready && children}</MapWeatherContext.Provider>
      </div>
    </div>
  );
}
