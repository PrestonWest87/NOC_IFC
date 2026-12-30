import { useMemo, useState, type Dispatch, type FormEvent, type SetStateAction } from "react";
import { useMutation } from "@tanstack/react-query";
import { Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { CheckCircle2, ChevronDown, FileDown, Send, Sparkles } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { EmptyState, Skeleton, Stat, Table, Td, Th } from "../../components/ui/Data";
import { Field, Input, Textarea } from "../../components/ui/Form";
import { MarkdownContent } from "../../components/MarkdownContent";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";
import { LEVEL_FILL, type Json } from "./geo";
import type { RegionalData } from "./useRegionalData";
import { AI_OFF, EMAIL_OFF, useIntegrations } from "../../hooks/useSystemStatus";
import { AiOffState } from "../../components/AiOffState";
import { ExecutiveBriefPrintDocument } from "./ExecutiveBriefPrintDocument";
import {
  ForecastOutlook,
  type ExecutiveForecastReportSnapshot,
  type ForecastOutlookState,
} from "./ForecastOutlook";
import { executiveP1SiteCount, scopeExecutiveData } from "./executiveScope";
import { printRegionalReport } from "./printRegionalReport";

const TOOLTIP = { contentStyle: { background: "var(--bg-card)", border: "1px solid var(--border-primary)", borderRadius: 4, fontSize: 12, color: "var(--text-primary)" } };
const LEGEND = { wrapperStyle: { fontSize: 11, color: "var(--text-secondary)" } };

type Slice = { name: string; value: number };
export type ExecutiveBriefResult = { scopeKey: string; content: string };

/** Leadership view: exposure KPIs, the AI weather briefing, risk distributions, and the executive SitRep broadcast. */
export function ExecutiveTab({
  data,
  briefing,
  setBriefing,
  canGenerate,
  canSendEmail,
  forecastState,
  setForecastState,
  forecastReport,
  setForecastReport,
}: {
  data: RegionalData;
  briefing: ExecutiveBriefResult | null;
  setBriefing: (brief: ExecutiveBriefResult) => void;
  canGenerate: boolean;
  canSendEmail: boolean;
  forecastState: ForecastOutlookState;
  setForecastState: Dispatch<SetStateAction<ForecastOutlookState>>;
  forecastReport: ExecutiveForecastReportSnapshot | null;
  setForecastReport: (snapshot: ExecutiveForecastReportSnapshot) => void;
}) {
  const { ai } = useIntegrations();
  const forecastContext = forecastReport?.context ?? null;
  const selectedSiteTypes = forecastState.selectedSiteTypes;
  const scopedData = useMemo(
    () => scopeExecutiveData(data, selectedSiteTypes),
    [data, selectedSiteTypes],
  );
  const { analytics } = scopedData;
  const totalSites = analytics?.total_sites || 0;
  const atRisk = analytics?.at_risk_sites || 0;
  const p1AtRisk = executiveP1SiteCount(scopedData);
  const forecastMetrics = forecastContext?.metrics;
  const p1Forecast = forecastMetrics?.priority_breakdown.find(group => group.priority === "P1");
  const tornadoForecast = forecastMetrics?.spc?.hazards.find(hazard => hazard.name === "Tornado");

  const spc: Slice[] = useMemo(() => (analytics?.spc_distribution || []).map((item: Json) => ({ name: item["SPC Risk"] || "None", value: item.count || 0 })), [analytics]);
  const nws: Slice[] = useMemo(() => (analytics?.nws_distribution || []).map((item: Json) => ({ name: item["NWS Alert"] || "None", value: item.count || 0 })), [analytics]);
  const nwsCount = (name: string) => nws.find(slice => slice.name === name)?.value ?? 0;
  const districts: Slice[] = useMemo(() => {
    const raw = analytics?.district_distribution;
    if (Array.isArray(raw)) return raw.map((item: Json) => ({ name: item.District || "Unknown", value: item.Count || 0 }));
    if (raw && typeof raw === "object") return Object.entries(raw).map(([name, value]) => ({ name, value: (value as Json)?.Count || 0 }));
    return [];
  }, [analytics]);
  const districtRisk: Json[] = useMemo(() => (Array.isArray(analytics?.district_risk_matrix) ? analytics.district_risk_matrix : [])
    .map((row: Json) => ({ name: row.District || "Unknown", ...Object.fromEntries(Object.entries(row).filter(([key]) => key !== "District")) })), [analytics]);
  const riskKeys = useMemo(() => [...new Set(districtRisk.flatMap(row => Object.keys(row).filter(key => key !== "name")))], [districtRisk]);

  const reportInput = useMemo(() => ({
    analytics: analytics ? {
      total_sites: analytics.total_sites,
      at_risk_sites: analytics.at_risk_sites,
      highest_risk: analytics.highest_risk,
      nws_distribution: analytics.nws_distribution,
    } : null,
    p1_at_risk: p1AtRisk,
    forecast_date: forecastContext?.date ?? null,
    forecast_data: forecastContext ? {
      site_count: forecastContext.metrics.site_count,
      forecasted_site_count: forecastContext.metrics.forecasted_site_count,
      precipitation_site_count: forecastContext.metrics.precipitation_site_count,
      average_peak_precipitation: forecastContext.metrics.average_peak_precipitation,
      priority_breakdown: forecastContext.metrics.priority_breakdown,
      condition_mentions: forecastContext.metrics.condition_mentions,
      spc: forecastContext.metrics.spc,
    } : null,
  }), [analytics, forecastContext, p1AtRisk]);
  const scopeKey = useMemo(() => inputScopeKey({
    forecast_date: forecastState.selectedDate || forecastContext?.date || null,
    site_types: [...selectedSiteTypes].sort((left, right) => left.localeCompare(right)),
    current_sites: scopedData.sites
      .map(site => ({
        id: site.id ?? null,
        name: site.name,
        site_type: site.loc_type ?? null,
        priority: site.priority ?? null,
        district: site.district ?? null,
      }))
      .sort((left, right) => String(left.id ?? left.name).localeCompare(String(right.id ?? right.name))),
  }), [
    forecastContext?.date,
    forecastState.selectedDate,
    scopedData.sites,
    selectedSiteTypes,
  ]);
  const currentBrief = briefing?.scopeKey === scopeKey ? briefing.content : null;

  const generate = useMutation({
    mutationFn: () => api.post<{ brief?: string }>("/llm/executive-weather-brief", reportInput)
      .then(response => ({ ...response.data, scopeKey })),
    onSuccess: result => setBriefing({ scopeKey: result.scopeKey, content: result.brief || "Report generated." }),
    onError: error => toast({ tone: "danger", title: "Report not generated", message: getApiErrorMessage(error, "Check the AI configuration.") }),
  });

  if (!analytics) {
    return data.locationsLoading || data.compileLoading
      ? <Skeleton className="h-96" />
      : <EmptyState icon={CheckCircle2} title="No analytics yet" description={data.sites.length ? "Regional analytics are compiling." : "No monitored locations to show. None have been added yet, or the facility filters on the Geospatial overlay hide them all."} />;
  }

  return (
    <div className="grid gap-5">
      <div className="grid gap-2">
        <p className="text-[11px] text-fg-muted">Current exposure · present-time status, independent of the selected forecast date.</p>
        <section aria-label="Current exposure indicators" className="grid grid-cols-2 gap-px border border-line bg-line md:grid-cols-3 2xl:grid-cols-6">
          {[
            { label: "Tracked assets", value: totalSites },
            { label: "In active risk zones", value: atRisk, hint: `${totalSites ? Math.round((atRisk / totalSites) * 1000) / 10 : 0}% exposure`, tone: atRisk ? "warning" as const : "neutral" as const },
            { label: "P1 assets at risk", value: p1AtRisk, hint: p1AtRisk ? "Immediate attention" : "Clear", tone: p1AtRisk ? "danger" as const : "success" as const },
            { label: "Sites under warnings", value: nwsCount("WARNING"), tone: nwsCount("WARNING") ? "danger" as const : "neutral" as const },
            { label: "Sites under watches", value: nwsCount("WATCH"), tone: nwsCount("WATCH") ? "alert" as const : "neutral" as const },
            { label: "Districts exposed", value: districts.length, hint: `Highest: ${analytics.highest_risk || "None"}` },
          ].map(item => <div key={item.label} className="bg-card px-5 py-4"><Stat label={item.label} value={item.value} hint={item.hint} tone={item.tone} /></div>)}
        </section>
      </div>

      {forecastContext && forecastMetrics && (
        <div className="grid gap-2">
          <div>
            <h2 className="text-sm font-semibold text-fg">Selected-day forecast · {forecastContext.date}</h2>
            <p className="text-[11px] text-fg-muted">These indicators update when the selected date or site-type scope changes; they are not current alerts.</p>
          </div>
          <section aria-label={`Forecast indicators for ${forecastContext.date}`} className="grid grid-cols-2 gap-px border border-line bg-line md:grid-cols-4">
            <div className="bg-card px-4 py-3">
              <Stat label="Sites with forecasts" value={`${forecastMetrics.forecasted_site_count}/${forecastMetrics.site_count}`} />
            </div>
            <div className="bg-card px-4 py-3">
              <Stat label="Sites with precipitation chance" value={forecastMetrics.precipitation_site_count} />
            </div>
            <div className="bg-card px-4 py-3">
              <Stat label="P1 sites with forecasts" value={p1Forecast ? `${p1Forecast.forecasted_site_count}/${p1Forecast.site_count}` : "Not available"} />
            </div>
            <div className="bg-card px-4 py-3">
              <Stat label="Tornado significant-hatch matches" value={tornadoForecast?.significant_hatch_site_count ?? "Not available"}
                hint={forecastMetrics.spc ? `SPC Day ${forecastMetrics.spc.day_index} · ${forecastMetrics.spc.status}` : "SPC data unavailable"} />
            </div>
          </section>
        </div>
      )}

      <ForecastOutlook
        data={data}
        view="executive"
        canGenerate={canGenerate}
        canSendEmail={canSendEmail}
        state={forecastState}
        setState={setForecastState}
        onExecutiveReportChange={setForecastReport}
      />

      <Panel title={<span className="inline-flex items-center gap-2"><Sparkles className="size-4 text-accent-cyan" aria-hidden />Executive weather report</span>}
        description={forecastContext
          ? `Summarizes current exposure and the outlook for ${forecastContext.date} across facilities in the current report scope.`
          : "No selected-day forecast is available. You can still generate a current-exposure report; it will not infer future conditions."}
        action={<div className="flex flex-wrap gap-2">
          <Button size="sm" icon={FileDown} disabled={!currentBrief}
            title={!currentBrief ? "Generate a report for the current reporting scope before exporting." : undefined}
            onClick={() => printRegionalReport(`NOC IFC Executive Weather Report${forecastContext?.date ? ` ${forecastContext.date}` : ""}`)}>
            Export PDF
          </Button>
          {canGenerate && <Button size="sm" icon={Sparkles} loading={generate.isPending} disabled={!ai || data.forecastLoading}
            title={!ai ? AI_OFF : data.forecastLoading ? "Waiting for the selected-day forecast data." : undefined}
            onClick={() => generate.mutate()}>
            {currentBrief ? "Regenerate report" : "Generate report"}
          </Button>}
        </div>}>
        {currentBrief
          ? <div className="max-w-[900px] text-[13px] leading-6 text-fg-secondary [&_h2]:text-fg [&_h3]:text-fg [&_strong]:text-fg"><MarkdownContent content={currentBrief} /></div>
          : !ai ? <AiOffState inline />
          : !forecastContext
            ? <p className="text-xs text-fg-muted">No selected-day forecast is available. A current-exposure report can still be generated; it will not infer future conditions.</p>
            : <p className="text-xs text-fg-muted">{canGenerate ? "Generate a report for the current exposure and selected forecast date." : "No report has been generated for this scope in this session."}</p>}
        {currentBrief && <ExecutiveBriefPrintDocument data={scopedData} briefing={currentBrief} forecastReport={forecastReport} />}
      </Panel>

      <div className="grid gap-5 lg:grid-cols-3">
        <DonutPanel title="SPC convective risk" slices={spc} total={totalSites} />
        <DonutPanel title="NWS alerts" slices={nws} total={totalSites} />
        <Panel title="Exposure by district">
          {districts.length === 0 ? <AllClear /> : (
            <ResponsiveContainer width="100%" height={240}>
              <BarChart data={districtRisk.length ? districtRisk : districts} layout="vertical" margin={{ left: 0, right: 12, top: 4, bottom: 4 }}>
                <CartesianGrid stroke="var(--border-primary)" strokeDasharray="3 4" horizontal={false} />
                <XAxis type="number" allowDecimals={false} tick={{ fill: "var(--text-muted)", fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis type="category" dataKey="name" width={84} tick={{ fill: "var(--text-muted)", fontSize: 11 }} tickFormatter={value => String(value).slice(0, 13)} axisLine={false} tickLine={false} />
                <Tooltip {...TOOLTIP} cursor={{ fill: "var(--bg-tertiary)" }} />
                {riskKeys.length
                  ? riskKeys.map(key => <Bar key={key} dataKey={key} stackId="risk" fill={LEVEL_FILL[key] || "var(--accent-blue)"} isAnimationActive={false} />)
                  : <Bar dataKey="value" fill="var(--accent-blue)" isAnimationActive={false} />}
                {riskKeys.length > 0 && <Legend {...LEGEND} iconType="square" />}
              </BarChart>
            </ResponsiveContainer>
          )}
        </Panel>
      </div>

      {canSendEmail && <SitrepForm data={scopedData} briefing={currentBrief} p1AtRisk={p1AtRisk} />}

      <details className="group rounded-sm border border-line bg-card">
        <summary className="flex cursor-pointer items-center justify-between px-5 py-3.5 select-none">
          <span className="text-sm font-semibold text-fg">Raw risk matrices</span>
          <ChevronDown className="size-4 text-fg-muted transition-transform group-open:rotate-180" aria-hidden />
        </summary>
        <div className="grid gap-5 border-t border-line p-5 xl:grid-cols-3">
          <MatrixTable title="By priority" rows={analytics.priority_risk_matrix} />
          <MatrixTable title="By district" rows={analytics.district_risk_matrix} />
          <MatrixTable title="By facility type" rows={analytics.type_risk_matrix} />
        </div>
      </details>
    </div>
  );
}

function AllClear() {
  return <p className="flex items-center gap-2 py-8 text-xs text-accent-green"><CheckCircle2 className="size-4" aria-hidden />All clear.</p>;
}

function inputScopeKey(input: unknown) {
  return JSON.stringify(input) ?? "";
}

function DonutPanel({ title, slices, total }: { title: string; slices: Slice[]; total: number }) {
  return (
    <Panel title={title} description={`Across ${total} tracked sites`}>
      {slices.length === 0 ? <AllClear /> : (
        <ResponsiveContainer width="100%" height={240}>
          <PieChart>
            <Pie data={slices} dataKey="value" nameKey="name" cx="50%" cy="45%" innerRadius={52} outerRadius={80} stroke="var(--bg-card)" isAnimationActive={false}>
              {slices.map(slice => <Cell key={slice.name} fill={LEVEL_FILL[slice.name] || "var(--text-muted)"} />)}
            </Pie>
            <Tooltip {...TOOLTIP} />
            <Legend {...LEGEND} verticalAlign="bottom" iconType="circle" />
          </PieChart>
        </ResponsiveContainer>
      )}
    </Panel>
  );
}

/** Array or keyed-object matrix as a table (first 20 rows). */
function MatrixTable({ title, rows: raw }: { title: string; rows: Json }) {
  const rows: Record<string, unknown>[] = Array.isArray(raw) ? raw
    : raw && typeof raw === "object" ? Object.entries(raw).map(([key, value]) => ({ key, ...(typeof value === "object" ? value as object : { value }) })) : [];
  const keys = rows.length ? Object.keys(rows[0]) : [];
  return (
    <section>
      <h3 className="mb-2 text-[10px] font-semibold tracking-[.12em] text-fg-muted uppercase">{title}</h3>
      {keys.length === 0 ? <p className="text-xs text-fg-muted">No data.</p> : (
        <div className="rounded-sm border border-line">
          <Table minWidth={260} compact>
            <thead><tr>{keys.map(key => <Th key={key}>{key}</Th>)}</tr></thead>
            <tbody>{rows.slice(0, 20).map((row, index) => <tr key={index}>{keys.map(key => <Td key={key}>{String(row[key] ?? "")}</Td>)}</tr>)}</tbody>
          </Table>
        </div>
      )}
    </section>
  );
}

/** Server-built executive SitRep: KPIs, the briefing (if generated), and analyst notes. */
function SitrepForm({ data, briefing, p1AtRisk }: { data: RegionalData; briefing: string | null; p1AtRisk: number }) {
  const { email } = useIntegrations();
  const [to, setTo] = useState("");
  const [notes, setNotes] = useState("");
  const send = useMutation({
    mutationFn: () => api.post<{ status?: string; message?: string }>("/email/regional-sitrep", {
      to, analytics: data.analytics, p1_at_risk: p1AtRisk, briefing: briefing ?? "", analyst_notes: notes,
    }).then(r => r.data),
    onSuccess: result => result.status === "ok"
      ? toast({ tone: "success", title: "SitRep sent", message: `Sent to ${to}` })
      : toast({ tone: "danger", title: "SitRep not sent", message: result.message || "SMTP send failed." }),
    onError: error => toast({ tone: "danger", title: "SitRep not sent", message: getApiErrorMessage(error, "SMTP send failed.") }),
  });
  return (
    <Panel title={<span className="inline-flex items-center gap-2"><Send className="size-4 text-fg-muted" aria-hidden />Executive SitRep</span>}
      description={`Emails the KPIs, distributions${briefing ? ", the AI briefing," : ""} and your notes.`}>
      <form className="grid max-w-3xl gap-3" onSubmit={(event: FormEvent) => { event.preventDefault(); send.mutate(); }}>
        <Field label="Recipients" hint="Separate multiple addresses with commas."><Input value={to} onChange={e => setTo(e.target.value)} placeholder="leadership@example.com" required /></Field>
        <Field label="Analyst notes" hint="Optional context or instructions."><Textarea rows={3} value={notes} onChange={e => setNotes(e.target.value)} /></Field>
        <Button type="submit" variant="primary" icon={Send} loading={send.isPending} disabled={!to.trim() || !email} title={email ? undefined : EMAIL_OFF} className="justify-self-start">Send SitRep</Button>
      </form>
    </Panel>
  );
}
