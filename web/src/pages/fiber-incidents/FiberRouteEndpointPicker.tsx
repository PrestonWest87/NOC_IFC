import { useState } from "react";
import { MapPin, X } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { Field, Input } from "../../components/ui/Form";
import { cx } from "../../utils/cx";
import { FiberNetworkMap, type FiberRouteEndpointSelection } from "./FiberNetworkMap";

type EndpointSide = "start" | "end";
type PickedEndpointLabel = { label: string; globalId: string };

export function FiberRouteEndpointPicker({
  startId,
  endId,
  onStartIdChange,
  onEndIdChange,
  layout = "stacked",
}: {
  startId: string;
  endId: string;
  onStartIdChange: (value: string) => void;
  onEndIdChange: (value: string) => void;
  layout?: "stacked" | "wide";
}) {
  const [mapOpen, setMapOpen] = useState(false);
  const [target, setTarget] = useState<EndpointSide | null>(null);
  const [selectedLabels, setSelectedLabels] = useState<Partial<Record<EndpointSide, PickedEndpointLabel>>>({});

  const toggleTarget = (side: EndpointSide) => {
    setMapOpen(true);
    setTarget(current => current === side ? null : side);
  };

  const selectPoint = (point: FiberRouteEndpointSelection) => {
    if (!target) return;
    const label = `${point.stationId} · ${point.kind === "SPLICE_POINT" ? "Splice" : "Handhole"}`;
    if (target === "start") {
      onStartIdChange(point.stationId);
      setSelectedLabels(current => ({ ...current, start: { label, globalId: point.id } }));
    } else {
      onEndIdChange(point.stationId);
      setSelectedLabels(current => ({ ...current, end: { label, globalId: point.id } }));
    }
    setTarget(null);
  };

  const updateId = (side: EndpointSide, value: string) => {
    if (side === "start") onStartIdChange(value);
    else onEndIdChange(value);
    setSelectedLabels(current => ({ ...current, [side]: undefined }));
  };

  return (
    <div className={cx("grid gap-3", layout === "wide" ? "sm:col-span-2 sm:grid-cols-2" : "sm:grid-cols-1")}>
      <Field label="Start station ID" required hint={selectedLabels.start
        ? `Selected from map: ${selectedLabels.start.label}. GlobalID: ${selectedLabels.start.globalId}.`
        : "Enter a station ID or GlobalID, or select a splice/handhole on the map."}>
        <div className="flex gap-2">
          <Input required maxLength={128} value={startId} className="min-w-0 flex-1" placeholder="Station ID or GlobalID"
            onChange={event => updateId("start", event.target.value)} />
          <Button size="sm" icon={target === "start" ? X : MapPin} variant={target === "start" ? "primary" : "secondary"}
            aria-pressed={target === "start"} onClick={() => toggleTarget("start")}>
            {target === "start" ? "Cancel pick" : "Pick on map"}
          </Button>
        </div>
      </Field>
      <Field label="End station ID" required hint={selectedLabels.end
        ? `Selected from map: ${selectedLabels.end.label}. GlobalID: ${selectedLabels.end.globalId}.`
        : "Enter a station ID or GlobalID, or select a splice/handhole on the map."}>
        <div className="flex gap-2">
          <Input required maxLength={128} value={endId} className="min-w-0 flex-1" placeholder="Station ID or GlobalID"
            onChange={event => updateId("end", event.target.value)} />
          <Button size="sm" icon={target === "end" ? X : MapPin} variant={target === "end" ? "primary" : "secondary"}
            aria-pressed={target === "end"} onClick={() => toggleTarget("end")}>
            {target === "end" ? "Cancel pick" : "Pick on map"}
          </Button>
        </div>
      </Field>
      {mapOpen && (
        <div className={cx("grid gap-2 rounded-sm border border-line p-2", layout === "wide" && "sm:col-span-2")}>
          <div className="flex items-center justify-between gap-3">
            <p className="text-[11px] text-fg-muted">
              {target ? `Click a splice or handhole point to set the ${target} endpoint.` : "Choose an endpoint, then click its splice or handhole point."}
            </p>
            <Button size="sm" variant="ghost" onClick={() => { setMapOpen(false); setTarget(null); }}>Hide map</Button>
          </div>
          <FiberNetworkMap height="360px" initialZoom={8.5} showStationIds endpointSelection={target} onEndpointSelect={selectPoint} />
        </div>
      )}
    </div>
  );
}
