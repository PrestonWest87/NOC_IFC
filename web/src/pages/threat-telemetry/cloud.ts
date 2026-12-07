import { useQuery } from "@tanstack/react-query";
import api from "../../utils/api";
import { chicagoDateString, chicagoNow } from "../../utils/timezone";

export type Outage = { id: number; provider?: string; service?: string; title?: string; description?: string; link?: string; is_resolved?: boolean; updated_at?: string };

/** Today's date in the formats provider notices use ("dec 4", "december 4", "2026-12-04", "12/04/2026"). */
function todayFormats() {
  const now = chicagoNow();
  const parts = (month: "short" | "long") => new Intl.DateTimeFormat("en-US", { timeZone: "America/Chicago", month, day: "numeric" }).formatToParts(now).map(part => part.value).join(" ").toLowerCase();
  return [parts("short"), parts("long"), chicagoDateString(now), `${String(now.getMonth() + 1).padStart(2, "0")}/${String(now.getDate()).padStart(2, "0")}/${now.getFullYear()}`];
}

/**
 * Drop scheduled-maintenance notices that are neither in progress nor dated today; Microsoft 365 incidents
 * always count as active.
 */
function isActiveIncident(outage: Outage, today: string[]) {
  if (outage.provider === "Microsoft 365") return true;
  const text = `${outage.title ?? ""} ${outage.description ?? ""}`.toLowerCase();
  const maintenance = /maintenance|scheduled|upcoming|update/.test(text);
  const inProgress = /in progress|started|currently undergoing/.test(text);
  return !maintenance || inProgress || today.some(format => text.includes(format));
}

/** Unresolved provider incidents that count as active, as shown on the Cloud services tab and in the status bar. */
export function activeIncidents(outages: Outage[] | undefined) {
  const today = todayFormats();
  return (outages ?? []).filter(outage => isActiveIncident(outage, today));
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
