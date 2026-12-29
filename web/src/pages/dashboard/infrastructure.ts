import api from "../../utils/api";
import type { Tone } from "../../components/ui/tones";
import { formatInChicago } from "../../utils/timezone";

/** Stability bands, lowest first; a value belongs to the first band whose `max` it is below. */
export const STABILITY_BANDS = [
  { max: 80, label: "Unstable", color: "var(--risk-red)", tone: "danger" },
  { max: 95, label: "Degraded", color: "var(--risk-yellow)", tone: "warning" },
  { max: 100, label: "Stable", color: "var(--risk-green)", tone: "success" },
] as const satisfies readonly { max: number; label: string; color: string; tone: Tone }[];

export type StabilityBand = (typeof STABILITY_BANDS)[number];

export const stabilityBand = (percent: number): StabilityBand =>
  STABILITY_BANDS.find(band => percent < band.max) ?? STABILITY_BANDS[STABILITY_BANDS.length - 1];

export const HISTORY_DAYS = [
  { id: "7", label: "7 days" },
  { id: "14", label: "14 days" },
  { id: "30", label: "30 days" },
] as const;

export type HistoryDays = (typeof HISTORY_DAYS)[number]["id"];

/** The report's tables, in display order; ids match the server's `InfrastructureStabilityWorkbook.Metrics`. */
export const INFRASTRUCTURE_METRICS = [
  { id: "swf", name: "Statewide Fiber (SWF)", description: "Statewide fiber route availability" },
  { id: "gt", name: "Generation & Transmission (G&T)", description: "G&T site and SCADA link availability" },
  { id: "datacenter", name: "Data Center", description: "Data center power, cooling, and compute availability" },
  { id: "backbone", name: "Network Backbone", description: "Core routing and transport availability" },
] as const;

/** Averages of a set of hourly samples; a detail is null when the report table lacks that column. */
export type StabilityValues = { availability: number; response_time_ms: number | null; packet_loss: number | null; percent_down: number | null };

/** A device or interface over the 24-hour window; `interface`/`description` are empty for G&T and Data Center nodes, `site` is null when no SolarWinds alert mapped the node. */
export type StabilityDevice = {
  node: string; interface: string; description: string; site: string | null; hours: number;
  lowest_availability: number; lowest_at: string;
} & StabilityValues;

/** `GET /dashboard/infrastructure-stability`: metrics with samples in the last `history_days` Central days. */
export type InfrastructureStabilityResponse = {
  history_days: number;
  metrics: {
    id: string;
    /** Averages over the 24 hours ending at `latest_at`; each hour is the average of its devices. */
    current: StabilityValues;
    latest_at: string;
    /** Averages per Central calendar day (`YYYY-MM-DD`), oldest first. */
    daily: { day: string; values: StabilityValues }[];
    /** Devices that reported in the 24-hour window. */
    devices: number;
    /** Up to 10 devices below 100% in the 24-hour window, lowest first. */
    lowest: StabilityDevice[];
  }[];
};

/** The report's extra columns, shown under the gauge when a table has them (G&T and Data Center). */
export const STABILITY_DETAILS = [
  { key: "response_time_ms", label: "Avg response time", unit: " ms" },
  { key: "packet_loss", label: "Packet loss", unit: "%" },
  { key: "percent_down", label: "Percent down", unit: "%" },
] as const satisfies readonly { key: keyof StabilityValues; label: string; unit: string }[];

export type ImportResult = { samples: number; devices: number; metrics: string[] };

/** `start_at`/`end_at` are UTC, null when the export had no Start date/End date. */
export type ChangeRequest = { display_id: string; summary: string; status: string; risk_level: number; start_at: string | null; end_at: string | null };

const centralTime = (iso: string) => formatInChicago(iso, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZone: "America/Chicago" });

/** The scheduled window in Central time, e.g. "Dec 21, 12:00 PM – Dec 21, 3:00 PM"; "—" when the export had no dates. */
export const changeWindow = (change: ChangeRequest) =>
  change.start_at || change.end_at ? `${change.start_at ? centralTime(change.start_at) : "?"} – ${change.end_at ? centralTime(change.end_at) : "?"}` : "—";

/** `GET /dashboard/infrastructure-changes`: the imported Helix change calendar, highest risk first; `imported_at` is null before the first import. */
export type ChangeRequestsResponse = { imported_at: string | null; changes: ChangeRequest[] };

const DONE_STATUSES = new Set(["closed", "cancelled", "canceled"]);
/** Drops Closed and Cancelled changes from the panel and the PDF; the AI brief drops only Cancelled ones. */
export const openChanges = (data: ChangeRequestsResponse): ChangeRequestsResponse =>
  ({ ...data, changes: data.changes.filter(change => !DONE_STATUSES.has(change.status.trim().toLowerCase())) });

/** Helix risk levels 1-2 are Low, 3 Medium, 4-5 High (matches the server's `HelixChangeCalendarCsv.RiskBand`). */
export const CHANGE_RISK_BANDS = [
  { label: "High", tone: "danger", color: "var(--risk-red)" },
  { label: "Medium", tone: "warning", color: "var(--risk-yellow)" },
  { label: "Low", tone: "success", color: "var(--risk-green)" },
] as const satisfies readonly { label: string; tone: Tone; color: string }[];

export type IntrusiveMop = { id: number; work_orders: string; summary: string; level: MopLevel; date: string; description: string; created_by: string; created_at: string; source_email_id: number | null };
/** A MOP drafted from a Fiber Maintenance Notification; empty or null fields were not found in the email. */
export type MopSuggestion = {
  email_id: number; status: string; subject: string; sent_at: string | null; scheduled_at: string | null;
  work_orders: string; summary: string; level: MopLevel | null; date: string | null; description: string;
};
export type IntrusiveMopsResponse = { mops: IntrusiveMop[] };
/** Shared by the MOP panel and the brief panel; one request per refresh. */
export const MOPS_QUERY = {
  queryKey: ["infrastructure-mops"],
  queryFn: () => api.get<IntrusiveMopsResponse>("/dashboard/infrastructure-mops").then(r => r.data.mops),
  refetchInterval: 60000,
};
export const MOP_LEVELS = ["Low", "Medium", "High"] as const;
export type MopLevel = (typeof MOP_LEVELS)[number];
export const MOP_LEVEL_TONE: Record<MopLevel, Tone> = { High: "danger", Medium: "warning", Low: "success" };
/** "Mon, Dec 28, 2026" for a YYYY-MM-DD calendar date (read as a date, not converted between time zones). */
export const mopDate = (date: string) =>
  new Date(`${date}T12:00:00Z`).toLocaleDateString("en-US", { weekday: "short", month: "short", day: "numeric", year: "numeric", timeZone: "UTC" });

export const changeRisk = (level: number) => CHANGE_RISK_BANDS[level >= 4 ? 0 : level === 3 ? 1 : 2];

export type MetricMeta = (typeof INFRASTRUCTURE_METRICS)[number];
export type MetricData = InfrastructureStabilityResponse["metrics"][number];
