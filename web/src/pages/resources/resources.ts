import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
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
  site_id: number | null; site_name: string; updated_at: string; updated_by: string | null;
};
/** A fiber site with one Resource Allocation status; manually saved overrides are recalculated after equipment changes. */
export type ResourceSite = {
  id: number; name: string; lat: number | null; lon: number | null; loc_type: string | null;
  status: SiteStatus; status_updated_at: string | null; status_updated_by: string | null;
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

/** Readiness points a fiber site contributes: green 100%, yellow 50%, red 0%. */
export const SITE_SCORE: Record<SiteStatus, number> = { DOWN: 0, DEGRADED: 0.5, GOOD: 1 };

export type ReadinessCategory = { key: "equipment" | "personnel" | "sites" | "installed"; label: string; points: number; total: number };
export type ReadinessGroup = { key: "deployable" | "site"; label: string; categories: ReadinessCategory[]; points: number; total: number; percent: number | null };
/** Permanent install readiness: READY scores 100%; DEPLOYED is in use but scores 0%. */
export const installReady = (status: string) => status === "READY";
/**
 * Two pooled ("cumulative") readiness scores, matching ResourceReadiness on the server. Deployable: movable equipment
 * (READY 1; DEPLOYED, MAINTENANCE, and FAILED 0; UNAVAILABLE excluded) and every tech (Available 1, En route 0.5, otherwise 0).
 * Overall site readiness: site status (GOOD 1, DEGRADED 0.5, DOWN 0) and permanent installs (READY 1; other statuses 0).
 * FAILED equipment or a deployed permanent install degrades an otherwise-good site. Percent = points ÷ items, or null with nothing to count.
 */
export function readiness({ equipment, personnel, sites }: { equipment: Equipment[]; personnel: Personnel[]; sites: ResourceSite[] }) {
  const movable = equipment.filter(counted);
  const installs = equipment.filter(item => item.is_permanent);
  const equipmentScore: ReadinessCategory = { key: "equipment", label: "Ready equipment", points: movable.filter(item => item.status === "READY").length, total: movable.length };
  const personnelScore: ReadinessCategory = { key: "personnel", label: "Personnel", points: personnel.reduce((sum, tech) => sum + (tech.status === "AVAILABLE" ? 1 : tech.status === "EN_ROUTE" ? 0.5 : 0), 0), total: personnel.length };
  const siteScore: ReadinessCategory = { key: "sites", label: "Site status", points: sites.reduce((sum, site) => sum + SITE_SCORE[site.status], 0), total: sites.length };
  const installedScore: ReadinessCategory = { key: "installed", label: "Equipment status", points: installs.filter(item => installReady(item.status)).length, total: installs.length };
  const group = (key: ReadinessGroup["key"], label: string, categories: ReadinessCategory[]): ReadinessGroup => {
    const points = categories.reduce((sum, category) => sum + category.points, 0);
    const total = categories.reduce((sum, category) => sum + category.total, 0);
    return { key, label, categories, points, total, percent: percentOf(points, total) };
  };
  return {
    deployable: group("deployable", "Deployable readiness", [equipmentScore, personnelScore]),
    site: group("site", "Overall site readiness", [siteScore, installedScore]),
    categories: [equipmentScore, personnelScore, siteScore, installedScore],
  };
}
export const percentOf = (points: number, total: number) => total ? Math.round((100 * points) / total) : null;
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
/** FAILED scores 0; UNAVAILABLE is held by an outside custodian and excluded from deployable readiness. */
export const UNCOUNTED = ["UNAVAILABLE"];
/** Deployable scoring counts movable equipment except Unavailable; Failed items are included at 0, like the server. */
export const counted = (item: Equipment) => !item.is_permanent && !UNCOUNTED.includes(item.status);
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
/** Mirrors the server rules in ResourceCommands; the server stays authoritative. READY goes anywhere. */
export const STATUS_LOCATIONS: Record<string, string[]> = {
  READY: ["CAMPUS", "SITE", "TECH", "OFFSITE"],
  DEPLOYED: ["SITE", "TECH"], MAINTENANCE: ["CAMPUS", "OFFSITE"],
  FAILED: ["CAMPUS", "SITE", "TECH", "OFFSITE"], UNAVAILABLE: ["OFFSITE"],
};

/** Fiber site a tech or equipment item is at (a tech's site for equipment they carry); null when at the home base or offsite. */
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
    failed: [sites, equipment, personnel, categories].find(query => query.isError),
  };
}
export type ResourceData = ReturnType<typeof useResourceData>;

/** Set a site's Resource Allocation status; the site list refreshes afterwards. */
export function useSetSiteStatus() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ id, status }: { id: number; status: SiteStatus }) => api.put<ResourceSite>(`/resources/sites/${id}/status`, { status }).then(r => r.data),
    onSuccess: site => toast({ tone: "success", title: `${site.name}: ${SITE_STATUS[site.status].label}` }),
    onError: error => toast({ tone: "danger", title: "Status not saved", message: getApiErrorMessage(error, "The site status could not be saved.") }),
    onSettled: () => queryClient.invalidateQueries({ queryKey: SITES_KEY }),
  });
}

export type Assignment =
  | { type: "equipment"; id: number; body: { status: string; status_description: string; location_kind: string; site_id?: number | null; tech_id?: number | null } }
  | { type: "personnel"; id: number; body: { status: string; site_kind: string; site_id?: number | null } };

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
export const PERSONNEL_CSV = ["id", "name", "email", "phone", "status", "site"];

export function exportEquipmentCsv(items: Equipment[]) {
  downloadCsv("equipment.csv", EQUIPMENT_CSV, items.map(item => [
    item.id, item.name, item.category, item.status, item.status_description, item.location.kind,
    item.location.kind === "SITE" ? item.location.site_name : "", item.location.tech_name, item.location.offsite_custodian, item.is_permanent,
  ].map(value => csvSafe(String(value ?? "")))));
}

export function exportPersonnelCsv(techs: Personnel[]) {
  downloadCsv("personnel.csv", PERSONNEL_CSV, techs.map(tech => [
    tech.id, tech.name, tech.email, tech.phone, tech.status, tech.site_kind === "SITE" ? tech.site_name : "CAMPUS",
  ].map(value => csvSafe(String(value ?? "")))));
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
