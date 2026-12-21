import { p1SiteCount, type AffectedSite, type Json } from "./geo";
import { siteTypeLabel } from "./forecastMetrics";
import type { RegionalData } from "./useRegionalData";

const SPC_ORDER = ["HIGH", "MDT", "ENH", "SLGT", "MRGL", "TSTM", "None"];
const NWS_ORDER = ["WARNING", "WATCH", "ADVISORY", "STATEMENT", "None"];
const HAZARD_RANKS: Record<string, number> = {
  HIGH: 100, MDT: 90, ENH: 80, SLGT: 70, MRGL: 60, TSTM: 50,
  EXTREME: 95, SEVERE: 85, MODERATE: 75, MINOR: 65,
  WARNING: 85, WATCH: 75, ADVISORY: 65, STATEMENT: 55, NONE: 0,
};
const RISK_LABELS = ["HIGH", "MDT", "ENH", "SLGT", "MRGL", "TSTM", "WARNING", "WATCH", "ADVISORY", "OTHER"];

/** Rebuilds the current-exposure analytics inside the Executive forecast's selected site-type scope. */
export function scopeExecutiveData(data: RegionalData, selectedSiteTypes: string[]): RegionalData {
  if (selectedSiteTypes.length === 0) return data;

  const selected = new Set(selectedSiteTypes.map(siteTypeLabel));
  const sites = data.sites.filter(site => selected.has(siteTypeLabel(site.loc_type)));
  const affectedSites = data.affectedSites.filter(site => selected.has(siteTypeLabel(site.Type)));

  return {
    ...data,
    sites,
    affectedSites,
    analytics: data.analytics ? buildScopedAnalytics(sites, affectedSites) : data.analytics,
  };
}

export function executiveP1SiteCount(data: RegionalData) {
  return p1SiteCount(data.affectedSites);
}

function buildScopedAnalytics(sites: RegionalData["sites"], affectedSites: AffectedSite[]): Json {
  const worstBySite = new Map<string, { rank: number; site: AffectedSite }>();
  const spcRiskBySite = new Map<string, string>();
  const nwsAlertBySite = new Map<string, string>();

  for (const site of affectedSites) {
    const name = String(site["Monitored Site"] || "Unknown");
    const hazard = String(site.Hazard || "");
    const rank = hazardRank(hazard);
    const prior = worstBySite.get(name);
    if (!prior || rank > prior.rank) worstBySite.set(name, { rank, site });

    if (hazard.toUpperCase().includes("SPC:")) {
      const label = ["HIGH", "MDT", "ENH", "SLGT", "MRGL", "TSTM"]
        .find(candidate => hazard.toUpperCase().includes(candidate)) ?? "TSTM";
      if (HAZARD_RANKS[label] > HAZARD_RANKS[spcRiskBySite.get(name) ?? "NONE"]) {
        spcRiskBySite.set(name, label);
      }
    } else {
      const label = ["WARNING", "WATCH", "ADVISORY"]
        .find(candidate => hazard.toUpperCase().includes(candidate)) ?? "STATEMENT";
      if (HAZARD_RANKS[label] > HAZARD_RANKS[nwsAlertBySite.get(name) ?? "NONE"]) {
        nwsAlertBySite.set(name, label);
      }
    }
  }

  const worstRows = [...worstBySite.values()].map(item => item.site);
  const highestRiskSite = [...worstBySite.values()]
    .sort((left, right) => right.rank - left.rank)[0]?.site;
  const riskLabels = [...new Set(worstRows.map(site => primaryLabel(site.Hazard)))].sort();
  return {
    total_sites: sites.length,
    at_risk_sites: worstRows.length,
    highest_risk: highestRiskSite ? primaryLabel(highestRiskSite.Hazard) : "None",
    spc_distribution: orderedDistribution(
      sites.map(site => spcRiskBySite.get(site.name) ?? "None"),
      SPC_ORDER,
      "SPC Risk",
    ),
    nws_distribution: orderedDistribution(
      sites.map(site => nwsAlertBySite.get(site.name) ?? "None"),
      NWS_ORDER,
      "NWS Alert",
    ),
    type_distribution: mostCommon(worstRows.map(site => String(site.Type || "General")), "Facility Type"),
    district_distribution: mostCommon(worstRows.map(site => String(site.District || "Central")), "District"),
    priority_risk_matrix: riskMatrix(worstRows, site => String(site.Priority || "P3-Moderate"), "Priority", riskLabels),
    type_risk_matrix: riskMatrix(worstRows, site => String(site.Type || "General"), "Type", riskLabels),
    district_risk_matrix: riskMatrix(worstRows, site => String(site.District || "Central"), "District", riskLabels),
  };
}

function hazardRank(value: unknown) {
  const hazard = String(value ?? "").toUpperCase();
  return Math.max(10, ...Object.entries(HAZARD_RANKS)
    .filter(([label]) => hazard.includes(label))
    .map(([, rank]) => rank));
}

function primaryLabel(value: unknown) {
  const hazard = String(value ?? "").toUpperCase();
  return RISK_LABELS.find(label => label !== "OTHER" && hazard.includes(label)) ?? "OTHER";
}

function orderedDistribution(values: string[], order: string[], labelKey: string) {
  const counts = new Map<string, number>();
  for (const value of values) counts.set(value, (counts.get(value) ?? 0) + 1);
  return order
    .map((label, index) => ({ label, index, count: counts.get(label) ?? 0 }))
    .sort((left, right) => right.count - left.count || left.index - right.index)
    .map(item => ({ [labelKey]: item.label, count: item.count }));
}

function mostCommon(values: string[], labelKey: string) {
  const counts = new Map<string, number>();
  for (const value of values) counts.set(value, (counts.get(value) ?? 0) + 1);
  return [...counts.entries()]
    .map(([label, count], index) => ({ label, count, index }))
    .sort((left, right) => right.count - left.count || left.index - right.index)
    .map(item => ({ [labelKey]: item.label, Count: item.count }));
}

function riskMatrix(
  sites: AffectedSite[],
  group: (site: AffectedSite) => string,
  field: string,
  labels: string[],
) {
  const grouped = new Map<string, Map<string, number>>();
  for (const site of sites) {
    const key = group(site);
    const counts = grouped.get(key) ?? new Map<string, number>();
    const label = primaryLabel(site.Hazard);
    counts.set(label, (counts.get(label) ?? 0) + 1);
    grouped.set(key, counts);
  }
  return [...grouped.entries()]
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([key, counts]) => ({
      [field]: key,
      ...Object.fromEntries(labels.map(label => [label, counts.get(label) ?? 0])),
    }));
}
