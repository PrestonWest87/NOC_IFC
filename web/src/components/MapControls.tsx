import { CloudRain, Maximize2, Minimize2 } from "lucide-react";
import { Button } from "./ui/Button";

/** Top-right map toolbar: optional radar toggle and window-fill fullscreen. Rendered by `MapContainer`. */
export function MapControls({ radar, expanded, onToggleExpanded }: {
  radar?: { on: boolean; onToggle: () => void };
  expanded: boolean;
  onToggleExpanded: () => void;
}) {
  return (
    <div role="toolbar" aria-label="Map controls" className="absolute top-2 right-2 z-20 flex gap-2">
      {radar && (
        <Button size="sm" icon={CloudRain} aria-pressed={radar.on} onClick={radar.onToggle} className="shadow-md">
          {radar.on ? "Hide radar" : "Show radar"}
        </Button>
      )}
      <Button size="sm" icon={expanded ? Minimize2 : Maximize2} aria-pressed={expanded} onClick={onToggleExpanded}
        title={expanded ? "Exit fullscreen (Esc)" : "Fullscreen"} className="shadow-md">
        {expanded ? "Exit" : "Fullscreen"}
      </Button>
    </div>
  );
}
