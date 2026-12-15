import { useEffect, useMemo, useRef } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import api from "../../utils/api";

export type Alert = {
  id: number;
  node_name?: string | null;
  ip_address?: string | null;
  status?: string | null;
  severity?: string | null;
  event_category?: string | null;
  device_type?: string | null;
  mapped_location?: string | null;
  received_at?: string | null;
  is_dispatched?: boolean;
  needs_dispatch?: boolean;
  acknowledged_by?: string | null;
  acknowledged_at?: string | null;
  dispatched_by?: string | null;
  dispatched_at?: string | null;
};
export type Location = {
  id: number;
  name: string | null;
  lat: number | null;
  lon: number | null;
  loc_type: string | null;
  district?: string | null;
  under_maintenance?: boolean | null;
  maintenance_etr?: string | null;
  maintenance_reason?: string | null;
  status_modified_by?: string | null;
  status_modified_at?: string | null;
};
export type TimelineEvent = { id: number; timestamp?: string | null; source?: string | null; message?: string | null; site_name?: string | null };
type Dashboard = {
  alerts: Alert[];
  events: TimelineEvent[];
  active_issue_counts: Record<string, number>;
  locations: Location[];
  investigating_sites: string[];
};
export type Cluster = {
  alerts: Alert[];
  site_metadata?: { district?: string | null; primary_coms?: string | null; secondary_coms?: string | null };
  domains_affected?: string[];
  patient_zero?: Alert | null;
};
/** `[cause, score, priority, evidence, blast radius, patient zero, cascade delay]` from `/rca/analyze`. */
type RootCauseTuple = [string, number, string, string[], string, string | null, string];
export type ChronicNode = { "Node Name": string; "Total Incidents (60 Days)": number; "Device Type": string | null; Site: string };
export type ChronicSite = { Site: string; "Total Incidents (60 Days)": number };
export type Analysis = {
  clustered: Record<string, Cluster>;
  fleet_outages: { provider: string; affected_sites: string[]; event_type: string; severity: string }[];
  root_cause: Record<string, RootCauseTuple>;
  /** `[offending nodes, hotspots, forecast]`; `[]` without the Predictive Analytics tab, nulls when there is no history. */
  chronic_insights: [ChronicNode[] | null, ChronicSite[] | null, string | null] | [];
};
export type RootCause = { cause: string; priority: string; patientZero: string | null; blastRadius: string; evidence: string[] };

export type SiteStatus = "up" | "actionRequired" | "needsDispatch" | "investigating" | "dispatched";
/** A monitored site with its live alert state, as the map and the site dialog use it. */
export type Site = {
  name: string;
  lat: number | null;
  lon: number | null;
  loc_type: string | null;
  alert_count: number;
  is_dispatched: boolean;
  needs_dispatch: boolean;
  is_investigating: boolean;
  under_maintenance: boolean;
  maintenance_etr: string | null;
  maintenance_reason: string | null;
  status_modified_by: string | null;
  status_modified_at: string | null;
  status: SiteStatus;
};

/**
 * Map status precedence: a site with no unresolved issue is up (maintenance is only an annotation); otherwise
 * a dispatched ticket wins over investigating, which wins over needs-dispatch.
 */
function siteStatus(alertCount: number, dispatched: boolean, investigating: boolean, needsDispatch: boolean): SiteStatus {
  if (alertCount === 0) return "up";
  if (dispatched) return "dispatched";
  if (investigating) return "investigating";
  return needsDispatch ? "needsDispatch" : "actionRequired";
}

/** "P1 - CRITICAL" → 1; unknown priorities sort as P3. */
export function priorityTier(priority: string | undefined) {
  const match = /P(\d)/i.exec(priority ?? "");
  return match ? Number(match[1]) : 3;
}

type Patch = (current: Dashboard) => Dashboard;

/**
 * AIOps RCA data: the board (every 10 s while live), root-cause analysis (every 60 s while live, only with
 * `Action: Run RCA Analysis`, which `/rca/analyze` requires), the derived site list, and the workflow mutations.
 * Mutations patch the board cache from the completed write, then refetch to pick up other operators' changes.
 */
export function useRcaData({ live, boardEnabled, analysisEnabled, allowedSiteTypes }: {
  live: boolean; boardEnabled: boolean; analysisEnabled: boolean; allowedSiteTypes?: string[] | null;
}) {
  const queryClient = useQueryClient();

  const board = useQuery({
    queryKey: ["rca-dashboard"],
    queryFn: () => api.get<Dashboard>("/rca/dashboard").then(response => response.data),
    enabled: boardEnabled,
    refetchInterval: live ? 10_000 : false,
    refetchIntervalInBackground: true,
  });
  const analysis = useQuery({
    queryKey: ["rca-analyze"],
    queryFn: () => api.post<Analysis>("/rca/analyze").then(response => response.data),
    enabled: analysisEnabled,
    refetchInterval: live ? 60_000 : false,
    refetchIntervalInBackground: true,
    retry: 1,
    staleTime: 10_000,
  });

  const patch = (change: Patch) => queryClient.setQueryData<Dashboard>(["rca-dashboard"], current => current && change(current));
  const refresh = (withAnalysis = false) => {
    queryClient.invalidateQueries({ queryKey: ["rca-dashboard"] });
    if (withAnalysis) queryClient.invalidateQueries({ queryKey: ["rca-analyze"] });
  };
  const markDispatched = (ids: number[], dispatched: boolean) => {
    const set = new Set(ids);
    patch(current => ({ ...current, alerts: current.alerts.map(alert => set.has(alert.id) ? { ...alert, is_dispatched: dispatched, needs_dispatch: false } : alert) }));
    refresh(true);
  };

  const investigate = useMutation({
    mutationFn: (input: { site: string; is_investigating: boolean }) => api.post("/rca/investigate", input),
    onSuccess: (_result, { site, is_investigating }) => {
      patch(current => {
        const sites = new Set(current.investigating_sites);
        if (is_investigating) sites.add(site); else sites.delete(site);
        return { ...current, investigating_sites: [...sites] };
      });
      refresh();
    },
  });
  const acknowledge = useMutation({
    mutationFn: (ids: number[]) => api.post("/rca/acknowledge", ids),
    onSuccess: () => refresh(true),
  });
  const dispatch = useMutation({
    mutationFn: ({ ids, dispatched }: { ids: number[]; dispatched: boolean }) => api.post("/rca/dispatch", { alert_ids: ids, is_dispatched: dispatched }),
    onSuccess: (_result, { ids, dispatched }) => markDispatched(ids, dispatched),
  });
  const needsDispatch = useMutation({
    mutationFn: ({ site, needs }: { site: string; needs: boolean }) => api.post("/rca/needs-dispatch", { site, needs_dispatch: needs }),
    onSuccess: (_result, { site, needs }) => {
      patch(current => ({
        ...current,
        alerts: current.alerts.map(alert => alert.mapped_location === site ? { ...alert, needs_dispatch: needs, ...(needs ? { is_dispatched: false } : {}) } : alert),
      }));
      refresh();
    },
  });
  const resolveSite = useMutation({
    mutationFn: (site: string) => api.post("/rca/resolve-site", { site_name: site }),
    onSuccess: (_result, site) => {
      patch(current => ({
        ...current,
        alerts: current.alerts.filter(alert => alert.mapped_location !== site),
        active_issue_counts: { ...current.active_issue_counts, [site]: 0 },
        investigating_sites: current.investigating_sites.filter(name => name !== site),
      }));
      refresh(true);
    },
  });
  const maintenance = useMutation({
    mutationFn: (input: { site_name: string; is_maint: boolean; etr: string; reason: string }) => api.post("/rca/site-maintenance", input),
    onSuccess: (_result, input) => {
      patch(current => ({
        ...current,
        locations: current.locations.map(location => location.name === input.site_name ? {
          ...location,
          under_maintenance: input.is_maint,
          maintenance_etr: input.is_maint && input.etr ? input.etr : null,
          maintenance_reason: input.is_maint ? input.reason : null,
        } : location),
      }));
      refresh();
    },
  });

  const data = board.data;
  const sites = useMemo<Site[]>(() => {
    if (!data) return [];
    const investigating = new Set(data.investigating_sites);
    const locations = allowedSiteTypes?.length ? data.locations.filter(location => location.loc_type && allowedSiteTypes.includes(location.loc_type)) : data.locations;
    return locations.filter(location => location.name).map(location => {
      const name = location.name!;
      const siteAlerts = data.alerts.filter(alert => alert.mapped_location === name);
      const alertCount = Number(data.active_issue_counts[name] ?? siteAlerts.length);
      const dispatched = siteAlerts.length > 0 && siteAlerts.every(alert => alert.is_dispatched);
      const needs = siteAlerts.some(alert => alert.needs_dispatch);
      return {
        name, lat: location.lat, lon: location.lon, loc_type: location.loc_type,
        alert_count: alertCount, is_dispatched: dispatched, needs_dispatch: needs, is_investigating: investigating.has(name),
        under_maintenance: Boolean(location.under_maintenance),
        maintenance_etr: location.maintenance_etr ?? null, maintenance_reason: location.maintenance_reason ?? null,
        status_modified_by: location.status_modified_by ?? null, status_modified_at: location.status_modified_at ?? null,
        status: siteStatus(alertCount, dispatched, investigating.has(name), needs),
      };
    });
  }, [data, allowedSiteTypes]);

  // Investigating clears itself when a site's alerts drop from some to none.
  const previousCounts = useRef<Record<string, number>>({});
  const { mutate: setInvestigating } = investigate;
  useEffect(() => {
    const previous = previousCounts.current;
    for (const site of sites) {
      if ((previous[site.name] ?? 0) > 0 && site.alert_count === 0 && site.is_investigating) {
        setInvestigating({ site: site.name, is_investigating: false });
      }
    }
    previousCounts.current = Object.fromEntries(sites.map(site => [site.name, site.alert_count]));
  }, [sites, setInvestigating]);

  // Browser notification when new alerts arrive (after the first load).
  const alertTotal = data?.alerts.length ?? 0;
  const previousTotal = useRef(0);
  useEffect(() => {
    if (typeof Notification !== "undefined" && Notification.permission === "default") void Notification.requestPermission();
  }, []);
  useEffect(() => {
    const added = alertTotal - previousTotal.current;
    if (previousTotal.current > 0 && added > 0 && typeof Notification !== "undefined" && Notification.permission === "granted") {
      new Notification(`NOC Alert: ${added} new alert(s)`, { body: `${added} new alert(s) detected on the AIOps RCA board.`, icon: "/favicon.ico" });
    }
    previousTotal.current = alertTotal;
  }, [alertTotal]);

  const alerts = useMemo(() => data?.alerts ?? [], [data]);
  const clustered = analysis.data?.clustered;
  const rootCauses = analysis.data?.root_cause;
  const siteAlerts = (site: string) => clustered?.[site]?.alerts ?? alerts.filter(alert => alert.mapped_location === site);
  const rootCause = (site: string): RootCause | null => {
    const tuple = rootCauses?.[site];
    if (!tuple) return null;
    return { cause: tuple[0] ?? "Unknown", priority: tuple[2] ?? "P3 - MODERATE", evidence: tuple[3] ?? [], blastRadius: tuple[4] ?? "Unknown", patientZero: tuple[5] ?? null };
  };

  // Sites with something to work: analyzed clusters, root causes, or unresolved alerts; highest priority first.
  const incidents = useMemo(() => {
    const allowed = new Set(sites.map(site => site.name));
    const names = new Set([...Object.keys(clustered ?? {}), ...Object.keys(rootCauses ?? {}), ...alerts.map(alert => alert.mapped_location ?? "")]);
    return [...names].filter(name => allowed.has(name)).sort((a, b) =>
      priorityTier(rootCauses?.[a]?.[2]) - priorityTier(rootCauses?.[b]?.[2]) || a.localeCompare(b));
  }, [sites, clustered, rootCauses, alerts]);

  return {
    board, analysis, sites, alerts, incidents, events: data?.events ?? [],
    siteAlerts, rootCause, cluster: (site: string) => clustered?.[site],
    markDispatched, investigate, acknowledge, dispatch, needsDispatch, resolveSite, maintenance,
  };
}

export type RcaData = ReturnType<typeof useRcaData>;
