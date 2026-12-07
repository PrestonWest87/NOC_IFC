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
/** A fiber site from /resources/sites with its AIOps health. */
export type ResourceSite = {
  id: number; name: string; lat: number | null; lon: number | null; loc_type: string | null;
  status: "up" | "down" | "needs_response" | "ticketed"; alert_count: number; under_maintenance: boolean;
  /** AIOps priority with its SLA, e.g. "P1 - CRITICAL (SLA: 15 Minutes)"; null while the site is up. */
  priority: string | null;
};
type HomeBase = { site_id: number | null; name: string };

export const ALLOCATE = "Action: Allocate Resources";
export const MANAGE = "Action: Manage Resources";

type Color = [number, number, number, number];
// Same palette as the AIOps Active Board map.
export const SITE_STATUS: Record<ResourceSite["status"], { label: string; color: Color; swatch: string; tone: Tone }> = {
  up: { label: "Up / clear", color: [34, 197, 94, 220], swatch: "#22c55e", tone: "success" },
  down: { label: "Down / action required", color: [239, 68, 68, 220], swatch: "#ef4444", tone: "danger" },
  needs_response: { label: "Needs field response", color: [248, 250, 252, 235], swatch: "#f8fafc", tone: "neutral" },
  ticketed: { label: "Ticket sent", color: [168, 85, 247, 230], swatch: "#a855f7", tone: "violet" },
};

const PRIORITY_TONE: Record<number, Tone> = { 1: "danger", 2: "alert", 3: "warning", 4: "info", 5: "neutral" };
/** Split an AIOps priority into tier (1 most urgent; 9 when unknown), short label ("P1 Critical"), SLA, and badge tone. */
export function sitePriority(priority: string | null | undefined) {
  if (!priority) return null;
  const match = /P(\d)\s*-\s*([A-Z]+)/i.exec(priority);
  const tier = match ? Number(match[1]) : 9;
  const name = match ? match[2].charAt(0) + match[2].slice(1).toLowerCase() : priority;
  return { tier, label: match ? `P${tier} ${name}` : priority, sla: /SLA:\s*([^)]+)/i.exec(priority)?.[1]?.trim() ?? null, tone: PRIORITY_TONE[tier] ?? "warning" as Tone };
}
/** Most urgent first: by priority tier, then down before up, then name. */
export const byUrgency = (a: ResourceSite, b: ResourceSite) =>
  (sitePriority(a.priority)?.tier ?? 10) - (sitePriority(b.priority)?.tier ?? 10) || Number(a.status === "up") - Number(b.status === "up") || a.name.localeCompare(b.name);

export const CATEGORIES: Record<string, string> = {
  MOBILE_GENERATOR: "Mobile generator", STATIC_GENERATOR: "Static generator", REPLACEMENT_EQUIPMENT: "Replacement equipment",
};
export const EQUIPMENT_STATUSES: Record<string, { label: string; tone: Tone }> = {
  READY: { label: "Ready", tone: "success" },
  NOT_READY: { label: "Not ready", tone: "danger" },
  DEPLOYED: { label: "Deployed", tone: "info" },
  MAINTENANCE: { label: "Maintenance", tone: "alert" },
};
export const PERSONNEL_STATUSES: Record<string, { label: string; tone: Tone }> = {
  AVAILABLE: { label: "Available", tone: "success" },
  ON_SITE: { label: "On site", tone: "info" },
  EN_ROUTE: { label: "En route", tone: "accent" },
  RETURNING: { label: "Returning", tone: "alert" },
  OFF_DUTY: { label: "Off duty", tone: "neutral" },
};
export const equipmentStatus = (status: string) => EQUIPMENT_STATUSES[status] ?? { label: status, tone: "neutral" as Tone };
export const personnelStatus = (status: string) => PERSONNEL_STATUSES[status] ?? { label: status, tone: "neutral" as Tone };

/** CAMPUS is the configured home base (a monitored site, or LR Campus when none is set). */
export const locationKinds = (home: string): Record<string, string> =>
  ({ CAMPUS: `Home base (${home})`, SITE: "Monitored site", TECH: "With a tech", OFFSITE: "Offsite" });
/** Mirrors the server rules in ResourceCommands; the server stays authoritative. READY and NOT_READY go anywhere. */
export const STATUS_LOCATIONS: Record<string, string[]> = {
  READY: ["CAMPUS", "SITE", "TECH", "OFFSITE"], NOT_READY: ["CAMPUS", "SITE", "TECH", "OFFSITE"],
  DEPLOYED: ["SITE", "TECH"], MAINTENANCE: ["CAMPUS", "OFFSITE"],
};

/** Fiber site a tech or equipment item is at (a tech's site for equipment they carry); null when at the home base or offsite. */
export const equipmentSiteId = (item: Equipment) => item.location.site_kind === "SITE" ? item.location.site_id : null;
export const personnelSiteId = (tech: Personnel) => tech.site_kind === "SITE" ? tech.site_id : null;

export const EQUIPMENT_KEY = ["resources-equipment"];
export const PERSONNEL_KEY = ["resources-personnel"];
const POLL_MS = 30_000;

/** Home base, fiber sites, equipment, and techs; polled so the board follows other users' changes. */
export function useResourceData() {
  const home = useQuery({ queryKey: ["resources-home-base"], queryFn: () => api.get<HomeBase>("/resources/home-base").then(r => r.data) });
  const sites = useQuery({ queryKey: ["resources-sites"], queryFn: () => api.get<ResourceSite[]>("/resources/sites").then(r => r.data), refetchInterval: POLL_MS });
  const equipment = useQuery({ queryKey: EQUIPMENT_KEY, queryFn: () => api.get<Equipment[]>("/resources/equipment").then(r => r.data), refetchInterval: POLL_MS });
  const personnel = useQuery({ queryKey: PERSONNEL_KEY, queryFn: () => api.get<Personnel[]>("/resources/personnel").then(r => r.data), refetchInterval: POLL_MS });
  return {
    home: home.data?.name ?? "LR Campus",
    sites: sites.data ?? [],
    equipment: equipment.data ?? [],
    personnel: personnel.data ?? [],
    loading: sites.isPending || equipment.isPending || personnel.isPending,
    failed: [sites, equipment, personnel].find(query => query.isError),
  };
}
export type ResourceData = ReturnType<typeof useResourceData>;

export type Assignment =
  | { type: "equipment"; id: number; body: { status: string; status_description: string; location_kind: string; site_id?: number | null; tech_id?: number | null } }
  | { type: "personnel"; id: number; body: { status: string; site_kind: string; site_id?: number | null } };

/** Apply allocation changes; equipment and personnel lists refresh afterwards either way. */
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
    },
  });
}

/** A tech's email and phone on one line, for tooltips and search. */
export const techContact = (tech: Personnel) => [tech.email, tech.phone].filter(Boolean).join(" · ");

// Column order matches ResourceCommands.EquipmentCsvColumns / PersonnelCsvColumns, so an export re-imports as updates.
const EQUIPMENT_CSV = ["id", "name", "category", "status", "status_description", "location_kind", "site", "tech", "offsite_custodian", "is_permanent"];
const PERSONNEL_CSV = ["id", "name", "email", "phone", "status", "site"];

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
      toast({ tone: "success", title: "CSV imported", message: `${result.added} added, ${result.updated} updated.` });
    },
    onError: error => toast({ tone: "danger", title: "CSV not imported", message: getApiErrorMessage(error, "No rows were imported.") }),
  });
}
