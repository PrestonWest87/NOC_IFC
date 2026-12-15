import { LineLayer, ScatterplotLayer } from "@deck.gl/layers";
import type { Tone } from "../../components/ui/tones";
import type { Site, SiteStatus } from "./useRcaData";

type Color = [number, number, number, number];

/** Map colors match the previous board so operators' color meanings carry over. */
export const SITE_STATUS: Record<SiteStatus, { label: string; color: Color; swatch: string; tone: Tone; radius: number }> = {
  up: { label: "Up / clear", color: [34, 197, 94, 220], swatch: "#22c55e", tone: "success", radius: 2000 },
  actionRequired: { label: "Down / action required", color: [239, 68, 68, 220], swatch: "#ef4444", tone: "danger", radius: 4000 },
  needsDispatch: { label: "Needs dispatch", color: [248, 250, 252, 235], swatch: "#f8fafc", tone: "neutral", radius: 4000 },
  investigating: { label: "Investigating", color: [245, 158, 11, 230], swatch: "#f59e0b", tone: "warning", radius: 3500 },
  dispatched: { label: "Ticket dispatched", color: [168, 85, 247, 230], swatch: "#a855f7", tone: "violet", radius: 3000 },
};
export const SITE_STATUS_ORDER: SiteStatus[] = ["up", "actionRequired", "needsDispatch", "investigating", "dispatched"];

export type SitePoint = Site & { position: [number, number] };
type Link = { source: [number, number]; target: [number, number] };

/**
 * Site markers. Sites sharing exact coordinates fan out on a small ring around a shared anchor, joined by spokes,
 * so every marker stays clickable. Maintenance is a thick blue outline that never hides the alert color.
 */
export function siteLayers(sites: Site[]) {
  const groups = new Map<string, (Site & { lat: number; lon: number })[]>();
  for (const site of sites) {
    const lat = Number(site.lat);
    const lon = Number(site.lon);
    if (site.lat == null || site.lon == null || !Number.isFinite(lat) || !Number.isFinite(lon)) continue;
    const key = `${lat.toFixed(6)}_${lon.toFixed(6)}`;
    groups.set(key, [...(groups.get(key) ?? []), { ...site, lat, lon }]);
  }

  const points: SitePoint[] = [];
  const links: Link[] = [];
  const anchors: { position: [number, number] }[] = [];
  for (const group of groups.values()) {
    if (group.length === 1) {
      points.push({ ...group[0], position: [group[0].lon, group[0].lat] });
      continue;
    }
    const ordered = [...group].sort((a, b) => a.name.localeCompare(b.name));
    const anchor: [number, number] = [ordered.reduce((sum, site) => sum + site.lon, 0) / ordered.length, ordered.reduce((sum, site) => sum + site.lat, 0) / ordered.length];
    const radiusMeters = Math.min(750, 225 * Math.sqrt(ordered.length));
    const longitudeScale = Math.max(Math.cos((anchor[1] * Math.PI) / 180), 0.2);
    anchors.push({ position: anchor });
    ordered.forEach((site, index) => {
      const angle = -Math.PI / 2 + (2 * Math.PI * index) / ordered.length;
      const position: [number, number] = [
        anchor[0] + (radiusMeters * Math.cos(angle)) / (111_320 * longitudeScale),
        anchor[1] + (radiusMeters * Math.sin(angle)) / 111_320,
      ];
      points.push({ ...site, position });
      links.push({ source: anchor, target: position });
    });
  }

  // Alerting sites draw above healthy ones.
  const ordered = [...points].sort((a, b) => Number(a.status !== "up") - Number(b.status !== "up"));
  return [
    new LineLayer<Link>({
      id: "site-colocation-links", data: links, getSourcePosition: d => d.source, getTargetPosition: d => d.target,
      getColor: [148, 163, 184, 150], getWidth: 1, widthUnits: "pixels",
    }),
    new ScatterplotLayer<SitePoint>({
      id: "sites", data: ordered, pickable: true, stroked: true,
      getPosition: d => d.position,
      getFillColor: d => SITE_STATUS[d.status].color,
      getRadius: d => SITE_STATUS[d.status].radius, radiusMinPixels: 4, radiusMaxPixels: 15,
      getLineColor: d => d.under_maintenance ? [59, 130, 246, 255] : [255, 255, 255, d.status === "up" ? 255 : 200],
      getLineWidth: d => d.under_maintenance ? 4 : d.status === "up" ? 1 : 2,
      lineWidthUnits: "pixels", lineWidthMinPixels: 1, lineWidthMaxPixels: 4,
    }),
    new ScatterplotLayer<{ position: [number, number] }>({
      id: "site-colocation-anchors", data: anchors, getPosition: d => d.position, getRadius: 60,
      getFillColor: [15, 23, 42, 235], getLineColor: [226, 232, 240, 255], radiusMinPixels: 3, radiusMaxPixels: 4, stroked: true,
    }),
  ];
}

/** Hover card lines for a site marker. */
export function siteHoverLines(site: Site) {
  const dispatch = site.is_dispatched ? "Ticket dispatched" : site.needs_dispatch ? "Needs dispatch" : site.alert_count > 0 ? "Not dispatched" : "No dispatch pending";
  return [
    site.name,
    `Status: ${SITE_STATUS[site.status].label}`,
    `Unresolved alerts: ${site.alert_count}`,
    `Dispatch: ${dispatch}`,
    site.is_investigating ? "Investigating" : "",
    site.under_maintenance ? "Under maintenance" : "",
    "Select to manage",
  ].filter(Boolean);
}
