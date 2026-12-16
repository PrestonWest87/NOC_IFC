import { useEffect, useMemo, useState } from "react";
import { BitmapLayer } from "@deck.gl/layers";
import type { Tone } from "../../components/ui/tones";
import { formatInChicago } from "../../utils/timezone";

/* Loosely typed GeoJSON and compile-map payloads: the backend passes NWS/SPC/USGS properties through as-is. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Json = any;
export type RGBA = [number, number, number, number];

/** Monitored location from `/regional/locations`. */
export type Location = { id?: number; name: string; loc_type?: string; district?: string; priority?: string | number; lat: number | null; lon: number | null; current_spc_risk?: string };

/** Affected-site row from compile-map position 4 (keys as the backend writes them). */
export type AffectedSite = {
  "Monitored Site"?: string; District?: string; Type?: string; Priority?: string | number;
  Hazard?: string; Severity?: string; HazardExpires?: string; HazardEffective?: string;
  [key: string]: unknown;
};

// IEM WMS of the NEXRAD base-reflectivity composite: transparent where there is no echo (the static USCOMP PNG is opaque black).
// Requested in Web Mercator (EPSG:3857 metres for lon -126..-66, lat 21..50) so BitmapLayer can stretch it linearly over
// RADAR_BOUNDS; an EPSG:4326 image needed per-pixel reprojection in the shader, which skewed when zoomed in.
const RADAR_BOUNDS: [number, number, number, number] = [-126, 21, -66, 50];
const RADAR_URL = "https://mesonet.agron.iastate.edu/cgi-bin/wms/nexrad/n0q.cgi?SERVICE=WMS&VERSION=1.1.1&REQUEST=GetMap&LAYERS=nexrad-n0q-900913&STYLES=&FORMAT=image/png&TRANSPARENT=true&SRS=EPSG:3857&BBOX=-14026256,2391879,-7347086,6446276&WIDTH=2400&HEIGHT=1457";

// Upstream updates every 5 minutes; polling at half that keeps the overlay at most ~2.5 minutes behind it.
const RADAR_POLL_MS = 150_000;

/** CONUS radar overlay, re-fetched every 2.5 minutes while `enabled`; the previous image stays up until the new one loads. */
export function useRadarLayer(enabled: boolean) {
  const [fetchedAt, setFetchedAt] = useState(Date.now);
  useEffect(() => {
    if (!enabled) return;
    const id = setInterval(() => setFetchedAt(Date.now()), RADAR_POLL_MS);
    return () => clearInterval(id);
  }, [enabled]);
  return useMemo(() => enabled ? radarLayer(fetchedAt) : null, [enabled, fetchedAt]);
}

const radarLayer = (fetchedAt: number) => new BitmapLayer({
  id: "radar", image: `${RADAR_URL}&_=${fetchedAt}`, bounds: RADAR_BOUNDS, opacity: 0.7,
});

/** Numeric priority tier from values like "P1", "1", or 1 (default 3). */
export function priorityTier(priority: unknown): number {
  const match = String(priority ?? "").match(/\d+/);
  return match ? parseInt(match[0], 10) : 3;
}

/** Unique monitored sites at P1 among affected-site rows. */
export function p1SiteCount(sites: AffectedSite[]) {
  return new Set(sites.filter(site => priorityTier(site.Priority) === 1).map(site => site["Monitored Site"])).size;
}

export function plainText(value: unknown): string {
  return String(value ?? "").replace(/<[^>]*>/g, "").replace(/\s+/g, " ").trim();
}

/** A hazard label for display: the server's `[OOS]` and `EQ (OOS)` tags (kept in the data for filtering) read "out of state". */
export function hazardText(value: unknown): string {
  return plainText(value).replace(/\[OOS\]\s*/g, "Out of state · ").replace("EQ (OOS)", "EQ (out of state)");
}

export function formatDt(value: unknown) {
  const text = String(value ?? "");
  if (!text || text === "N/A") return "N/A";
  return formatInChicago(text, { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", timeZoneName: "short" }, text);
}

export function formatFireDate(value: unknown): string {
  if (value == null || value === "") return "Unknown";
  const numeric = Number(value);
  const date = new Date(Number.isFinite(numeric) && numeric > 1e11 ? numeric : String(value));
  return Number.isNaN(date.getTime()) ? "Unknown" : formatInChicago(date.toISOString());
}

/** A CAP message is current unless it is a cancellation, already expired, or not yet effective. */
export function isCurrentNws(properties: { messageType?: unknown; expires?: unknown; effective?: unknown } | undefined, nowMs: number): boolean {
  if (String(properties?.messageType || "").toLowerCase() === "cancel") return false;
  const expires = Date.parse(String(properties?.expires || ""));
  if (Number.isFinite(expires) && expires <= nowMs) return false;
  const effective = Date.parse(String(properties?.effective || ""));
  if (Number.isFinite(effective) && effective > nowMs) return false;
  return true;
}

export function pointInPolygon(px: number, py: number, ring: number[][]): boolean {
  let inside = false;
  for (let i = 0, j = ring.length - 1; i < ring.length; j = i++) {
    const [xi, yi] = ring[i];
    const [xj, yj] = ring[j];
    if ((yi > py) !== (yj > py) && px < ((xj - xi) * (py - yi)) / (yj - yi) + xi) inside = !inside;
  }
  return inside;
}

function polygonRings(geometry: Json): number[][][] | null {
  const coordinates = geometry?.coordinates;
  if (!coordinates) return null;
  if (geometry.type === "Polygon") return [coordinates[0]];
  if (geometry.type === "MultiPolygon") return coordinates.map((polygon: number[][][]) => polygon[0]);
  return null;
}

export type FeatureIndexEntry = { bbox: [number, number, number, number]; rings: number[][][]; props: Json };

/** Bounding-box index of the visible NWS polygons, for hover hit-testing without picking every layer. */
export function buildFeatureIndex(processedGeo: Json, visible: { warn?: boolean; watch?: boolean; oos?: boolean }) {
  const index: FeatureIndexEntry[] = [];
  const add = (collection: Json) => {
    for (const feature of collection?.features || []) {
      const rings = polygonRings(feature.geometry);
      if (!rings) continue;
      let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
      for (const ring of rings) {
        for (const [x, y] of ring) {
          minX = Math.min(minX, x); maxX = Math.max(maxX, x);
          minY = Math.min(minY, y); maxY = Math.max(maxY, y);
        }
      }
      index.push({ bbox: [minX, minY, maxX, maxY], rings, props: feature.properties });
    }
  };
  if (visible.warn) add(processedGeo?.ar_warn);
  if (visible.watch) add(processedGeo?.ar_watch);
  if (visible.oos) { add(processedGeo?.oos_warn); add(processedGeo?.oos_watch); }
  return index;
}

/** SPC categorical outlook fills (official SPC palette, kept as-is so the map matches NOAA products). */
export const SPC_FILL: Record<string, RGBA> = {
  TSTM: [192, 232, 192, 150], MRGL: [124, 205, 124, 180], SLGT: [246, 246, 123, 180],
  ENH: [230, 153, 0, 180], MDT: [255, 0, 0, 180], HIGH: [255, 0, 255, 180],
};
export const SPC_ORDER = ["HIGH", "MDT", "ENH", "SLGT", "MRGL", "TSTM", "None"];

/** Badge tones for SPC categories and NWS alert classes. */
export const LEVEL_TONE: Record<string, Tone> = {
  HIGH: "violet", MDT: "danger", ENH: "alert", SLGT: "warning", MRGL: "success", TSTM: "success",
  WARNING: "danger", WATCH: "alert", ADVISORY: "warning", STATEMENT: "info",
};
/** Chart fills for the same levels, as theme variables. */
export const LEVEL_FILL: Record<string, string> = {
  HIGH: "var(--accent-purple)", MDT: "var(--accent-red)", ENH: "var(--accent-orange)", SLGT: "var(--accent-yellow)",
  MRGL: "var(--accent-green)", TSTM: "var(--accent-cyan)",
  WARNING: "var(--accent-red)", WATCH: "var(--accent-pink)", ADVISORY: "var(--accent-yellow)", STATEMENT: "var(--accent-blue)",
};

export const STALE_STATUSES = ["stale", "error", "missing"];
