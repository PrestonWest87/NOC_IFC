import { useDeferredValue, useMemo, useState, type FormEvent } from "react";
import { useMutation } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, ArrowUpDown, CheckCircle2, FileDown, Search, Send, Sparkles, X } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Badge } from "../../components/ui/Badge";
import { EmptyState, Skeleton, Stat, Table, Td, Th } from "../../components/ui/Data";
import { Field, Input, Select } from "../../components/ui/Form";
import { MarkdownContent } from "../../components/MarkdownContent";
import { AiOffState } from "../../components/AiOffState";
import { csvSafe, downloadCsv } from "../../utils/csv";
import { chicagoDateString } from "../../utils/timezone";
import { cx } from "../../utils/cx";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";
import { formatDt, hazardText, priorityTier, type AffectedSite } from "./geo";
import type { RegionalData } from "./useRegionalData";
import { AI_OFF, EMAIL_OFF, useIntegrations } from "../../hooks/useSystemStatus";
import { ForecastOutlook } from "./ForecastOutlook";

const SITREP_LIMIT = 50;

/** Every site–hazard intersection for the filtered sites, with counts and the priority SitRep broadcast. */

type HazardSortKey = "site" | "priority" | "district" | "type" | "hazard" | "severity" | "effective" | "expires";
type HazardSort = { key: HazardSortKey; direction: 1 | -1 };
const BRIEF_INTERSECTION_LIMIT = 100;
const SORT_COLUMNS: { key: HazardSortKey; label: string }[] = [
  { key: "site", label: "Site" },
  { key: "priority", label: "Priority" },
  { key: "district", label: "District" },
  { key: "type", label: "Type" },
  { key: "hazard", label: "Hazard" },
  { key: "severity", label: "Severity" },
  { key: "effective", label: "Effective" },
  { key: "expires", label: "Expires" },
];

export function HazardTab({ data, briefing, setBriefing, canGenerate, canSendEmail }: {
  data: RegionalData;
  briefing: string | null;
  setBriefing: (brief: string) => void;
  canGenerate: boolean;
  canSendEmail: boolean;
}) {
  const [search, setSearch] = useState("");
  const [priorityFilter, setPriorityFilter] = useState("");
  const [siteTypeFilter, setSiteTypeFilter] = useState("");
  const [districtFilter, setDistrictFilter] = useState("");
  const [hazardFilter, setHazardFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [sort, setSort] = useState<HazardSort>({ key: "priority", direction: 1 });
  const deferredSearch = useDeferredValue(search.trim().toLowerCase());

  const rows = useMemo(() => {
    const seen = new Set<string>();
    return data.affectedSites
      .filter(site => {
        const name = displayValue(site["Monitored Site"]);
        const hazard = displayValue(site.Hazard);
        if (!name || !hazard) return false;
        const key = `${name.toLowerCase()}|${hazard.toLowerCase()}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      })
      .sort((a, b) => (priorityTier(a.Priority) - priorityTier(b.Priority))
        || (severityRank(b) - severityRank(a))
        || compareText(a["Monitored Site"], b["Monitored Site"]));
  }, [data.affectedSites]);

  const priorityOptions = useMemo(
    () => [...new Set(rows.map(row => priorityTier(row.Priority)))].sort((a, b) => a - b),
    [rows],
  );
  const siteTypeOptions = useMemo(() => distinctValues(rows.map(row => row.Type)), [rows]);
  const districtOptions = useMemo(() => distinctValues(rows.map(row => row.District)), [rows]);
  const hazardOptions = useMemo(() => distinctValues(rows.map(row => hazardText(row.Hazard))), [rows]);
  const severityOptions = useMemo(() => distinctValues(rows.map(row => row.Severity)), [rows]);

  const visibleRows = useMemo(() => {
    const filtered = rows.filter(row => {
      const searchValues = [
        row["Monitored Site"], row.Priority, row.District, row.Type, hazardText(row.Hazard),
        row.Severity, row.HazardEffective, row.HazardExpires,
      ].map(value => displayValue(value).toLowerCase());
      return (!deferredSearch || searchValues.some(value => value.includes(deferredSearch)))
        && (!priorityFilter || priorityTier(row.Priority) === Number(priorityFilter))
        && (!siteTypeFilter || displayValue(row.Type) === siteTypeFilter)
        && (!districtFilter || displayValue(row.District) === districtFilter)
        && (!hazardFilter || hazardText(row.Hazard) === hazardFilter)
        && (!severityFilter || displayValue(row.Severity) === severityFilter);
    });
    return filtered.sort((a, b) => compareRows(a, b, sort));
  }, [rows, deferredSearch, priorityFilter, siteTypeFilter, districtFilter, hazardFilter, severityFilter, sort]);

  const impactedSites = uniqueSiteCount(rows);
  const p1Sites = uniqueSiteCount(rows.filter(row => priorityTier(row.Priority) === 1));
  const p2Sites = uniqueSiteCount(rows.filter(row => priorityTier(row.Priority) === 2));
  const filtered = Boolean(search.trim() || priorityFilter || siteTypeFilter || districtFilter || hazardFilter || severityFilter);

  if (!data.analytics && (data.locationsLoading || data.compileLoading)) return <Skeleton className="h-96" />;

  const clearFilters = () => {
    setSearch("");
    setPriorityFilter("");
    setSiteTypeFilter("");
    setDistrictFilter("");
    setHazardFilter("");
    setSeverityFilter("");
  };

  const exportCsv = () => downloadCsv(
    `Hazard_Analytics_${chicagoDateString().replace(/-/g, "")}.csv`,
    ["Site", "Priority", "District", "Site type", "Hazard", "Severity", "Effective (source timestamp)", "Expires (source timestamp)"],
    visibleRows.map(row => [
      row["Monitored Site"], row.Priority, row.District, row.Type, hazardText(row.Hazard), row.Severity,
      row.HazardEffective, row.HazardExpires,
    ].map(value => csvSafe(displayValue(value)))),
  );

  return (
    <div className="grid gap-5">
      <section aria-label="Hazard summary" className="grid grid-cols-2 gap-px border border-line bg-line md:grid-cols-4">
        {[
          { label: "Sites impacted", value: impactedSites, tone: impactedSites ? "warning" as const : "success" as const },
          { label: "P1 impacts", value: p1Sites, hint: p1Sites ? "High risk" : "Clear", tone: p1Sites ? "danger" as const : "success" as const },
          { label: "P2 impacts", value: p2Sites },
          { label: "Unique hazards", value: new Set(rows.map(row => hazardText(row.Hazard))).size },
        ].map(item => <div key={item.label} className="bg-card px-5 py-4"><Stat label={item.label} value={item.value} hint={item.hint} tone={item.tone} /></div>)}
      </section>

      <HazardWeatherBriefPanel
        data={data}
        rows={rows}
        briefing={briefing}
        setBriefing={setBriefing}
        canGenerate={canGenerate}
      />

      <ForecastOutlook data={data} view="hazard" canSendEmail={canSendEmail} />

      <Panel flush title="Site and hazard intersections"
        description="Current weather and hazard geometry against sites in the active authorization and facility-filter scope."
        action={<Button size="sm" icon={FileDown} disabled={!visibleRows.length}
          title="Exports the currently filtered and sorted rows." onClick={exportCsv}>Export CSV</Button>}>
        <div className="grid gap-3 border-b border-line px-5 py-3">
          <div className="flex flex-wrap items-end gap-2">
            <label className="relative w-full sm:max-w-xs">
              <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-muted" aria-hidden />
              <Input type="search" value={search} onChange={event => setSearch(event.target.value)} maxLength={200}
                placeholder="Search site, hazard, district…" aria-label="Search site and hazard intersections" className="pl-9" />
            </label>
            <Select aria-label="Filter by priority" value={priorityFilter} onChange={event => setPriorityFilter(event.target.value)} className="w-full sm:w-36">
              <option value="">All priorities</option>
              {priorityOptions.map(priority => <option key={priority} value={priority}>P{priority}</option>)}
            </Select>
            <Select aria-label="Filter by site type" value={siteTypeFilter} onChange={event => setSiteTypeFilter(event.target.value)} className="w-full sm:w-40">
              <option value="">All site types</option>
              {siteTypeOptions.map(value => <option key={value} value={value}>{value}</option>)}
            </Select>
            <Select aria-label="Filter by district" value={districtFilter} onChange={event => setDistrictFilter(event.target.value)} className="w-full sm:w-40">
              <option value="">All districts</option>
              {districtOptions.map(value => <option key={value} value={value}>{value}</option>)}
            </Select>
            <Select aria-label="Filter by hazard" value={hazardFilter} onChange={event => setHazardFilter(event.target.value)} className="w-full sm:w-56">
              <option value="">All hazards</option>
              {hazardOptions.map(value => <option key={value} value={value}>{value}</option>)}
            </Select>
            <Select aria-label="Filter by severity" value={severityFilter} onChange={event => setSeverityFilter(event.target.value)} className="w-full sm:w-40">
              <option value="">All severities</option>
              {severityOptions.map(value => <option key={value} value={value}>{value}</option>)}
            </Select>
            {filtered && <Button size="sm" variant="ghost" icon={X} onClick={clearFilters}>Clear filters</Button>}
          </div>
          <p role="status" aria-live="polite" className="text-[11px] text-fg-muted">
            Showing {visibleRows.length} of {rows.length} intersections
          </p>
        </div>

        {rows.length === 0
          ? <EmptyState icon={CheckCircle2} title="All clear" description="No monitored site intersects the current active hazard geometry under the present authorization scope." />
          : visibleRows.length === 0
            ? <EmptyState title="No matching intersections" description="Change or clear the current search and filters to see hazard records." />
            : (
              <div className="max-h-[560px] overflow-y-auto" role="region" aria-label="Scrollable site and hazard intersections" tabIndex={0}>
                <Table minWidth={1120} compact>
                  <thead className="sticky top-0 z-10 bg-card">
                    <tr>
                      {SORT_COLUMNS.map(column => (
                        <Th key={column.key}
                          aria-sort={sort.key === column.key ? (sort.direction === 1 ? "ascending" : "descending") : "none"}
                          className="p-0">
                          <button type="button" onClick={() => setSort(current => current.key === column.key
                            ? { ...current, direction: current.direction === 1 ? -1 : 1 }
                            : { key: column.key, direction: column.key === "priority" ? 1 : -1 })}
                            className={cx("inline-flex w-full items-center gap-1 px-3 py-3 text-left uppercase hover:text-fg", sort.key === column.key && "text-fg")}>
                            {column.label}
                            {sort.key === column.key
                              ? (sort.direction === 1 ? <ArrowUp className="size-3" aria-hidden /> : <ArrowDown className="size-3" aria-hidden />)
                              : <ArrowUpDown className="size-3 opacity-40" aria-hidden />}
                          </button>
                        </Th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {visibleRows.map(row => {
                      const name = displayValue(row["Monitored Site"]);
                      const hazard = hazardText(row.Hazard);
                      const tier = priorityTier(row.Priority);
                      return (
                        <tr key={`${name}|${displayValue(row.District)}|${displayValue(row.Type)}|${hazard}`}>
                          <Td className="font-medium text-fg">{name}</Td>
                          <Td><Badge tone={tier === 1 ? "danger" : tier === 2 ? "alert" : "neutral"}>{displayValue(row.Priority) || `P${tier}`}</Badge></Td>
                          <Td>{displayValue(row.District) || "—"}</Td>
                          <Td>{displayValue(row.Type) || "—"}</Td>
                          <Td className="max-w-[320px] text-fg">{hazard}</Td>
                          <Td>{displayValue(row.Severity) || "—"}</Td>
                          <Td className="whitespace-nowrap">{row.HazardEffective ? formatDt(row.HazardEffective) : "—"}</Td>
                          <Td className="whitespace-nowrap">{row.HazardExpires ? formatDt(row.HazardExpires) : "—"}</Td>
                        </tr>
                      );
                    })}
                  </tbody>
                </Table>
              </div>
            )}
      </Panel>

      {canSendEmail && <HazardSitrepForm rows={rows} />}
    </div>
  );
}

const displayValue = (value: unknown) => String(value ?? "").trim();

function compareText(left: unknown, right: unknown) {
  return displayValue(left).localeCompare(displayValue(right), undefined, { numeric: true, sensitivity: "base" });
}

function distinctValues(values: unknown[]) {
  return [...new Set(values.map(displayValue).filter(Boolean))]
    .sort((left, right) => left.localeCompare(right, undefined, { numeric: true, sensitivity: "base" }));
}

function uniqueSiteCount(rows: AffectedSite[]) {
  return new Set(rows.map(row => displayValue(row["Monitored Site"])).filter(Boolean)).size;
}

function severityRank(row: AffectedSite) {
  const hazard = displayValue(row.Hazard).toUpperCase();
  const severity = displayValue(row.Severity).toUpperCase();
  if (hazard.includes("PDS") || severity.includes("PDS")) return 100;
  if (hazard.includes("SPC: HIGH")) return 95;
  if (severity.includes("WARNING")) return 90;
  if (severity.includes("HIGH")) return 85;
  if (hazard.includes("SPC: MDT")) return 80;
  if (severity.includes("WATCH")) return 70;
  if (hazard.includes("SPC: ENH")) return 65;
  if (severity.includes("MEDIUM")) return 50;
  if (severity.includes("ADVISORY")) return 40;
  if (hazard.includes("SPC: SLGT")) return 35;
  if (hazard.includes("SPC: MRGL")) return 25;
  return 0;
}

function isCriticalInfrastructure(row: AffectedSite) {
  const identity = `${displayValue(row.Type)} ${displayValue(row["Monitored Site"])}`.toUpperCase();
  return identity.includes("GENERAT")
    || identity.includes("POWER PLANT")
    || identity.includes("FIBER") && (identity.includes("CABINET") || identity.includes("HUT"));
}

function compareRows(left: AffectedSite, right: AffectedSite, sort: HazardSort) {
  let comparison = 0;
  if (sort.key === "priority") {
    comparison = priorityTier(left.Priority) - priorityTier(right.Priority);
  } else if (sort.key === "severity") {
    comparison = severityRank(left) - severityRank(right);
  } else if (sort.key === "effective" || sort.key === "expires") {
    const leftValue = Date.parse(displayValue(sort.key === "effective" ? left.HazardEffective : left.HazardExpires));
    const rightValue = Date.parse(displayValue(sort.key === "effective" ? right.HazardEffective : right.HazardExpires));
    const leftMissing = !Number.isFinite(leftValue), rightMissing = !Number.isFinite(rightValue);
    if (leftMissing !== rightMissing) return leftMissing ? 1 : -1;
    if (!leftMissing) comparison = leftValue - rightValue;
  } else {
    const value = (row: AffectedSite) => {
      if (sort.key === "site") return row["Monitored Site"];
      if (sort.key === "district") return row.District;
      if (sort.key === "type") return row.Type;
      if (sort.key === "hazard") return hazardText(row.Hazard);
      return row.Severity;
    };
    comparison = compareText(value(left), value(right));
  }

  if (comparison) return comparison * sort.direction;
  return priorityTier(left.Priority) - priorityTier(right.Priority)
    || severityRank(right) - severityRank(left)
    || compareText(left["Monitored Site"], right["Monitored Site"])
    || compareText(left.Hazard, right.Hazard);
}

function compareBriefPriority(left: AffectedSite, right: AffectedSite) {
  return priorityTier(left.Priority) - priorityTier(right.Priority)
    || Number(isCriticalInfrastructure(right)) - Number(isCriticalInfrastructure(left))
    || severityRank(right) - severityRank(left)
    || compareText(left["Monitored Site"], right["Monitored Site"])
    || compareText(left.Hazard, right.Hazard);
}

function boundedCount(value: unknown, fallback: number) {
  const count = Number(value);
  return Number.isInteger(count) && count >= 0 && count <= 100_000 ? count : fallback;
}

function HazardWeatherBriefPanel({ data, rows, briefing, setBriefing, canGenerate }: {
  data: RegionalData;
  rows: AffectedSite[];
  briefing: string | null;
  setBriefing: (brief: string) => void;
  canGenerate: boolean;
}) {
  const { ai } = useIntegrations();
  const intersections = useMemo(() => [...rows]
    .sort(compareBriefPriority)
    .slice(0, BRIEF_INTERSECTION_LIMIT)
    .map(row => ({
      site: displayValue(row["Monitored Site"]),
      priority: displayValue(row.Priority) || "Unknown",
      district: displayValue(row.District) || "Unknown",
      site_type: displayValue(row.Type) || "Unknown",
      hazard: hazardText(row.Hazard),
      severity: displayValue(row.Severity) || "Unknown",
      effective: displayValue(row.HazardEffective),
      expires: displayValue(row.HazardExpires),
    })), [rows]);

  const generate = useMutation({
    mutationFn: () => api.post<{ brief?: string }>("/llm/hazard-weather-brief", {
      analytics: {
        total_sites: boundedCount(data.analytics?.total_sites, data.sites.length),
        at_risk_sites: boundedCount(data.analytics?.at_risk_sites, uniqueSiteCount(rows)),
        highest_risk: displayValue(data.analytics?.highest_risk) || "None",
      },
      affected_sites: intersections,
      total_intersections: rows.length,
    }).then(response => response.data),
    onSuccess: result => setBriefing(result.brief || "Hazard brief generated."),
    onError: error => toast({
      tone: "danger",
      title: "Hazard brief not generated",
      message: getApiErrorMessage(error, "Check the AI configuration."),
    }),
  });

  const briefScope = rows.length > BRIEF_INTERSECTION_LIMIT
    ? `Within the active authorization and facility-filter scope, the brief includes the top ${BRIEF_INTERSECTION_LIMIT} priority-ranked intersections of ${rows.length}; table filters do not narrow it.`
    : `The brief uses all ${rows.length} current intersections in the active authorization and facility-filter scope; table filters do not narrow it.`;

  return (
    <Panel
      title={<span className="inline-flex items-center gap-2"><Sparkles className="size-4 text-accent-cyan" aria-hidden />AI hazard operational brief</span>}
      description={`${briefScope} Regenerate after feed updates to refresh the analysis.`}
      action={canGenerate && (
        <Button size="sm" icon={Sparkles} loading={generate.isPending}
          disabled={!ai || rows.length === 0}
          title={!ai ? AI_OFF : rows.length === 0 ? "There are no current site-hazard intersections to brief." : undefined}
          onClick={() => generate.mutate()}>
          {briefing ? "Regenerate brief" : "Generate brief"}
        </Button>
      )}>
      <div aria-busy={generate.isPending}>
        <p role="status" aria-live="polite" aria-atomic="true" className="mb-2 text-[11px] text-fg-muted">
          {generate.isPending ? "Generating the hazard brief…" : generate.isSuccess ? "Hazard brief generated." : ""}
        </p>
        {briefing
          ? <section aria-label="AI-generated hazard brief" className="max-w-[1000px] text-[13px] leading-6 text-fg-secondary [&_h2]:text-fg [&_h3]:text-fg [&_strong]:text-fg"><MarkdownContent content={briefing} /></section>
          : !ai ? <AiOffState inline />
            : rows.length === 0
              ? <p className="text-xs text-fg-muted">No current site-hazard intersections are available to brief.</p>
              : <p className="text-xs text-fg-muted">{canGenerate ? "Generate a brief to review named sites, priorities, and the technical meaning of current hazards." : "No hazard brief has been generated in this session."}</p>}
      </div>
    </Panel>
  );
}

/** HTML SitRep of the top intersections (priority order), built by the server. */
function HazardSitrepForm({ rows }: { rows: AffectedSite[] }) {
  const { email } = useIntegrations();
  const [to, setTo] = useState("");
  const send = useMutation({
    mutationFn: () => api.post<{ status?: string; message?: string }>("/email/hazard-sitrep", {
      to,
      sites: rows.slice(0, SITREP_LIMIT).map(row => ({ site: String(row["Monitored Site"] || ""), priority: String(row.Priority || ""), hazard: String(row.Hazard || ""), severity: String(row.Severity || "") })),
    }).then(r => r.data),
    onSuccess: result => result.status === "ok"
      ? toast({ tone: "success", title: "Hazard SitRep sent", message: `Sent to ${to}` })
      : toast({ tone: "danger", title: "SitRep not sent", message: result.message || "SMTP send failed." }),
    onError: error => toast({ tone: "danger", title: "SitRep not sent", message: getApiErrorMessage(error, "SMTP send failed.") }),
  });
  return (
    <Panel title={<span className="inline-flex items-center gap-2"><Send className="size-4 text-fg-muted" aria-hidden />Priority hazard SitRep</span>}
      description={`Emails an HTML summary of the first ${SITREP_LIMIT} intersections in priority order.`}>
      <form className="flex max-w-3xl flex-col gap-3 sm:flex-row sm:items-end" onSubmit={(event: FormEvent) => { event.preventDefault(); send.mutate(); }}>
        <Field label="Recipients" hint="Separate multiple addresses with commas." className="flex-1"><Input value={to} onChange={e => setTo(e.target.value)} placeholder="leadership@example.com" required /></Field>
        <Button type="submit" variant="primary" icon={Send} loading={send.isPending} disabled={!to.trim() || !email} title={email ? undefined : EMAIL_OFF} className="sm:mb-[22px]">Send SitRep</Button>
      </form>
    </Panel>
  );
}
