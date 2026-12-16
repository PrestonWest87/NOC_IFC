import { Binoculars, CloudRain, Maximize2, Minimize2, TriangleAlert } from "lucide-react";
import { Button } from "./ui/Button";
import type { MapWeather } from "./MapContainer";

const WEATHER_TOGGLES = [
  { key: "radar", noun: "radar", icon: CloudRain },
  { key: "warnings", noun: "warnings", icon: TriangleAlert },
  { key: "watches", noun: "watches", icon: Binoculars },
] as const;

/** Top-right map toolbar: optional radar/warnings/watches toggles and window-fill fullscreen. Rendered by `MapContainer`. */
export function MapControls({ weather, expanded, onToggleExpanded }: {
  weather?: { on: MapWeather; onToggle: (key: keyof MapWeather) => void };
  expanded: boolean;
  onToggleExpanded: () => void;
}) {
  return (
    <div role="toolbar" aria-label="Map controls" className="absolute top-2 right-2 left-14 z-20 flex flex-wrap justify-end gap-2 pointer-events-none [&>*]:pointer-events-auto">
      {weather && WEATHER_TOGGLES.map(({ key, noun, icon }) => (
        <Button key={key} size="sm" icon={icon} aria-pressed={weather.on[key]} onClick={() => weather.onToggle(key)} className="shadow-md">
          {weather.on[key] ? `Hide ${noun}` : `Show ${noun}`}
        </Button>
      ))}
      <Button size="sm" icon={expanded ? Minimize2 : Maximize2} aria-pressed={expanded} onClick={onToggleExpanded}
        title={expanded ? "Exit fullscreen (Esc)" : "Fullscreen"} className="shadow-md">
        {expanded ? "Exit" : "Fullscreen"}
      </Button>
    </div>
  );
}
