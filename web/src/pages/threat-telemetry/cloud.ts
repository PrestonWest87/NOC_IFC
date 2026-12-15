import { useQuery } from "@tanstack/react-query";
import api from "../../utils/api";

export type Outage = {
  id: number; provider?: string; service?: string; title?: string; description?: string; link?: string; is_resolved?: boolean; updated_at?: string;
  is_maintenance?: boolean; window_start?: string | null; window_end?: string | null;
  /** Server-computed for maintenance notices; null for incidents. */
  maintenance_status?: "planned" | "in_progress" | "completed" | null;
};

/** Unresolved provider incidents, excluding provider maintenance, as counted on the Cloud services tab and in the status bar. */
export function activeIncidents(outages: Outage[] | undefined) {
  return (outages ?? []).filter(outage => !outage.is_maintenance);
}

/** Planned and in-progress provider maintenance, soonest window first. */
export function openMaintenance(outages: Outage[] | undefined) {
  return (outages ?? [])
    .filter(outage => outage.maintenance_status === "planned" || outage.maintenance_status === "in_progress")
    .sort((a, b) => (a.window_start ?? "9999").localeCompare(b.window_start ?? "9999"));
}

/** Unresolved cloud outages, every 2 minutes. Shared by the Cloud services tab and the status bar (same cache). */
export function useActiveCloudOutages(enabled = true) {
  return useQuery({
    queryKey: ["outages"],
    queryFn: () => api.get<Outage[]>("/threat/cloud-outages", { params: { active_only: true } }).then(response => response.data),
    refetchInterval: 120000,
    enabled,
  });
}
