import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import api, { getApiErrorMessage } from "../../utils/api";
import { csvSafe, downloadCsv } from "../../utils/csv";
import { toast } from "../../utils/toast";
import type { Tone } from "../../components/ui/tones";

export type Location = {
  kind: string; label: string; site_kind: string | null; site_id: number | null; site_name: string | null;
  tech_id: number | null; tech_name: string | null; offsite_custodian: string | null;
};
export type Equipment = {
  id: number; name: string; category: string; status: string; status_description: string; is_permanent: boolean;
  location: Location; updated_at: string; updated_by: string | null;
};
export type Personnel = {
  id: number; name: string; email: string | null; phone: string | null; status: string; site_kind: string;
  site_id: number | null; site_name: string; updated_at: string; updated_by: string | null; off_duty_until: string | null;
};
/**
 * A fiber site. `status` is the more severe of the operator's `manual_status` (GOOD when none) and the `equipment_status`
 * the server derives from the equipment there; equipment never clears an operator's status. `status_note` is the
 * operator's comment.
 */
export type ResourceSite = {
  id: number; name: string; lat: number | null; lon: number | null; loc_type: string | null;
  status: SiteStatus; manual_status: SiteStatus; equipment_status: SiteStatus; status_note: string | null;
  status_updated_at: string | null; status_updated_by: string | null;
};
export type SiteStatus = "DOWN" | "DEGRADED" | "GOOD";
type HomeBase = { site_id: number | null; name: string };

export const ALLOCATE = "resources.allocate";
export const MANAGE = "resources.manage";

type Color = [number, number, number, number];
/** The three site statuses, most urgent first: red, yellow, green. */
export const SITE_STATUS: Record<SiteStatus, { label: string; color: Color; swatch: string; tone: Tone }> = {
  DOWN: { label: "Site down", color: [239, 68, 68, 230], swatch: "#ef4444", tone: "danger" },
  DEGRADED: { label: "Site degraded", color: [234, 179, 8, 230], swatch: "#eab308", tone: "warning" },
  GOOD: { label: "Site good", color: [34, 197, 94, 220], swatch: "#22c55e", tone: "success" },
};
const STATUS_ORDER = Object.keys(SITE_STATUS) as SiteStatus[];
/** Most urgent first: down, then degraded, then good; then by name. */
export const byUrgency = (a: ResourceSite, b: ResourceSite) =>
  STATUS_ORDER.indexOf(a.status) - STATUS_ORDER.indexOf(b.status) || a.name.localeCompare(b.name);

/**
 * Resource Allocation rules from the server (ResourceRules), the UI's only copy: where each equipment status may be, what
 * each status scores, and which statuses degrade a site. A status missing from `movable_scores` is not counted.
 */
export type ResourceRules = {
  site_statuses: SiteStatus[]; status_locations: Record<string, string[]>; install_statuses: string[];
  movable_scores: Record<string, number>; install_scores: Record<string, number>; personnel_scores: Record<string, number>;
  site_scores: Record<SiteStatus, number>; degrading_movable_statuses: string[]; degrading_install_statuses: string[];
  max_site_note_length: number;
};
export function useResourceRules() {
  return useQuery({ queryKey: ["resources-rules"], queryFn: () => api.get<ResourceRules>("/resources/rules").then(r => r.data), staleTime: Infinity }).data;
}
/** Whether equipment may have this status at this location kind; false until the rules load. */
export const statusAllowed = (rules: ResourceRules | undefined, status: string, kind: string, permanent: boolean) =>
  !!rules && (permanent ? kind === "SITE" && rules.install_statuses.includes(status) : !!rules.status_locations[status]?.includes(kind));
/** A score as the breakdown tables show it: "100%", "50%", or "Not counted" when the status has no score. */
export const scoreLabel = (scores: Record<string, number>, status: string) => status in scores ? `${Math.round(scores[status] * 100)}%` : "Not counted";

export type ReadinessScore = { points: number; total: number; percent: number | null };
/** Readiness computed on the server (GET /resources/readiness): two pooled groups and the four categories they pool. */
export type Readiness = Record<"deployable" | "site" | "equipment" | "personnel" | "sites" | "installed", ReadinessScore>;
/**
 * Board readiness. The key carries the records' fetch times so the scores refetch whenever the board's sites, equipment,
 * or techs do (after an edit or a poll) and never disagree with what the board shows.
 */
export function useReadiness(data: ResourceData) {
  return useQuery({
    queryKey: ["resources-readiness", data.updatedAt],
    queryFn: () => api.get<Readiness>("/resources/readiness").then(r => r.data),
    placeholderData: keepPreviousData,
  }).data;
}

export const readinessTone = (percent: number | null): Tone => percent == null ? "neutral" : percent >= 60 ? "success" : percent >= 30 ? "alert" : "danger";

/** An equipment type managed in Administration → Resource Allocation (Manage Resource Allocation Settings). Equipment stores the key. */
export type EquipmentCategory = { key: string; label: string; sort_order: number; item_count: number };
export const CATEGORIES_KEY = ["resources-equipment-categories"];
export const EQUIPMENT_STATUSES: Record<string, { label: string; tone: Tone }> = {
  READY: { label: "Ready", tone: "success" },
  DEPLOYED: { label: "Deployed", tone: "info" },
  MAINTENANCE: { label: "Maintenance", tone: "alert" },
  FAILED: { label: "Failed", tone: "danger" },
  UNAVAILABLE: { label: "Unavailable", tone: "neutral" },
};
export const PERSONNEL_STATUSES: Record<string, { label: string; tone: Tone }> = {
  AVAILABLE: { label: "Available", tone: "success" },
  EN_ROUTE: { label: "En route", tone: "accent" },
  COMMITTED: { label: "Committed", tone: "info" },
  OFF_DUTY: { label: "Off duty", tone: "neutral" },
};
export const equipmentStatus = (status: string) => EQUIPMENT_STATUSES[status] ?? { label: status, tone: "neutral" as Tone };
export const personnelStatus = (status: string) => PERSONNEL_STATUSES[status] ?? { label: status, tone: "neutral" as Tone };

/** CAMPUS is the configured home base (a monitored site, or LR Campus when none is set). */
export const locationKinds = (home: string): Record<string, string> =>
  ({ CAMPUS: `Home base (${home})`, SITE: "Monitored site", TECH: "With a tech", OFFSITE: "Offsite" });

/** Fiber site a tech or equipment item is at (a tech's site for equipment they carry); null at the home base or Remote. */
export const equipmentSiteId = (item: Equipment) => item.location.site_kind === "SITE" ? item.location.site_id : null;
export const personnelSiteId = (tech: Personnel) => tech.site_kind === "SITE" ? tech.site_id : null;

export const EQUIPMENT_KEY = ["resources-equipment"];
export const PERSONNEL_KEY = ["resources-personnel"];
export const SITES_KEY = ["resources-sites"];
const POLL_MS = 30_000;

/**
 * Home base, fiber sites, equipment, and techs; polled so the board follows other users' changes. `records` is false
 * for users whose only tab is the readiness brief: the server refuses them the records and serves only the home base.
 */
export function useResourceData(records = true) {
  const home = useQuery({ queryKey: ["resources-home-base"], queryFn: () => api.get<HomeBase>("/resources/home-base").then(r => r.data) });
  const sites = useQuery({ queryKey: SITES_KEY, queryFn: () => api.get<ResourceSite[]>("/resources/sites").then(r => r.data), refetchInterval: POLL_MS, enabled: records });
  const equipment = useQuery({ queryKey: EQUIPMENT_KEY, queryFn: () => api.get<Equipment[]>("/resources/equipment").then(r => r.data), refetchInterval: POLL_MS, enabled: records });
  const categories = useQuery({ queryKey: CATEGORIES_KEY, queryFn: () => api.get<EquipmentCategory[]>("/resources/equipment-categories").then(r => r.data), enabled: records });
  const personnel = useQuery({ queryKey: PERSONNEL_KEY, queryFn: () => api.get<Personnel[]>("/resources/personnel").then(r => r.data), refetchInterval: POLL_MS, enabled: records });
  return {
    home: home.data?.name ?? "LR Campus",
    sites: sites.data ?? [],
    equipment: equipment.data ?? [],
    personnel: personnel.data ?? [],
    categories: categories.data ?? [],
    /** Type label by key, in admin list order; an unknown key falls back to itself where it is read. */
    categoryLabels: Object.fromEntries((categories.data ?? []).map(category => [category.key, category.label])) as Record<string, string>,
    loading: sites.isPending || equipment.isPending || personnel.isPending,
    updatedAt: Math.max(sites.dataUpdatedAt, equipment.dataUpdatedAt, personnel.dataUpdatedAt),
    failed: [sites, equipment, personnel, categories].find(query => query.isError),
  };
}
export type ResourceData = ReturnType<typeof useResourceData>;

/** Set the operator's status and comment for a site; the site list refreshes afterwards. */
export function useSetSiteStatus() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ id, status, note }: { id: number; status: SiteStatus; note: string }) =>
      api.put<ResourceSite>(`/resources/sites/${id}/status`, { status, note }).then(r => r.data),
    onSuccess: site => toast({ tone: "success", title: `${site.name}: ${SITE_STATUS[site.status].label}` }),
    onError: error => toast({ tone: "danger", title: "Status not saved", message: getApiErrorMessage(error, "The site status could not be saved.") }),
    onSettled: () => queryClient.invalidateQueries({ queryKey: SITES_KEY }),
  });
}

export type Assignment =
  | { type: "equipment"; id: number; body: { status: string; status_description: string; location_kind: string; site_id?: number | null; tech_id?: number | null } }
  | { type: "personnel"; id: number; body: { status: string; site_kind: string; site_id?: number | null; off_duty_until?: string | null } };

/** Apply allocation or equipment-status changes; equipment, personnel, and site statuses refresh afterwards either way. */
export function useAssign() {
  const queryClient = useQueryClient();
  return useMutation({
    // ponytail: one request per record, not atomic; a mid-batch failure leaves earlier changes in place and is reported.
    mutationFn: async (changes: Assignment[]) => {
      for (const change of changes) await api.put(`/resources/${change.type}/${change.id}/assignment`, change.body);
    },
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: EQUIPMENT_KEY });
      queryClient.invalidateQueries({ queryKey: PERSONNEL_KEY });
      queryClient.invalidateQueries({ queryKey: SITES_KEY });
    },
  });
}

/** A tech's email and phone on one line, for tooltips and search. */
export const techContact = (tech: Personnel) => [tech.email, tech.phone].filter(Boolean).join(" · ");

// Column order matches ResourceCommands.EquipmentCsvColumns / PersonnelCsvColumns, so an export re-imports as updates.
export const EQUIPMENT_CSV = ["id", "name", "category", "status", "status_description", "location_kind", "site", "tech", "offsite_custodian", "is_permanent"];
export const PERSONNEL_CSV = ["id", "name", "email", "phone", "status", "site_kind", "site", "off_duty_until"];

export function exportEquipmentCsv(items: Equipment[]) {
  downloadCsv("equipment.csv", EQUIPMENT_CSV, items.map(item => [
    item.id, item.name, item.category, item.status, item.status_description, item.location.kind,
    item.location.kind === "SITE" ? item.location.site_name : "", item.location.tech_name, item.location.offsite_custodian, item.is_permanent,
  ].map(value => csvSafe(String(value ?? "")))));
}

export function exportPersonnelCsv(techs: Personnel[]) {
  downloadCsv("personnel.csv", PERSONNEL_CSV, techs.map(tech => [
    tech.id, tech.name, tech.email, tech.phone, tech.status, tech.site_kind,
    tech.site_kind === "SITE" ? tech.site_name : tech.site_kind === "CAMPUS" ? "CAMPUS" : "",
    tech.off_duty_until,
  ].map(value => csvSafe(String(value ?? "")))));
}

/** `off_duty_until` is a Central wall time without a zone suffix; format its displayed fields without browser-zone conversion. */
export function formatOffDutyUntil(value: string | null): string {
  if (!value) return "";
  const date = new Date(`${value}Z`);
  if (Number.isNaN(date.getTime())) return value;
  return `${date.toLocaleString("en-US", {
    timeZone: "UTC", month: "short", day: "numeric", year: "numeric", hour: "numeric", minute: "2-digit",
  })} CT`;
}

/** Upload a CSV that adds or updates equipment or techs; both lists refresh because equipment shows its tech. */
export function useCsvImport(type: "equipment" | "personnel") {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (csvText: string) =>
      api.post<{ imported_rows: number; added: number; updated: number }>(`/resources/${type}/import`, { csv_text: csvText }).then(response => response.data),
    onSuccess: result => {
      queryClient.invalidateQueries({ queryKey: EQUIPMENT_KEY });
      queryClient.invalidateQueries({ queryKey: PERSONNEL_KEY });
      queryClient.invalidateQueries({ queryKey: SITES_KEY });
      toast({ tone: "success", title: "CSV imported", message: `${result.added} added, ${result.updated} updated.` });
    },
    onError: error => toast({ tone: "danger", title: "CSV not imported", message: getApiErrorMessage(error, "No rows were imported.") }),
  });
}
