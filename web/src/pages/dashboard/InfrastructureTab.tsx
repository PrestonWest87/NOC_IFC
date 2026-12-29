import { useRef, useState, type ChangeEvent } from "react";
import { useMutation, useQuery, useQueryClient, type UseQueryResult } from "@tanstack/react-query";
import { CalendarClock, FileDown, Gauge, Sparkles, Upload } from "lucide-react";
import type { NumberDomain } from "recharts";
import { Badge, Notice } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { EmptyState, SegmentedControl, Skeleton, Table, Td, Th } from "../../components/ui/Data";
import { Panel } from "../../components/ui/PageShell";
import { AiOffState } from "../../components/AiOffState";
import { MarkdownContent } from "../../components/MarkdownContent";
import { AI_OFF, useIntegrations } from "../../hooks/useSystemStatus";
import { TONE_TEXT } from "../../components/ui/tones";
import api, { getApiErrorMessage } from "../../utils/api";
import { formatInChicago } from "../../utils/timezone";
import { toast } from "../../utils/toast";
import { printRegionalReport } from "../regional-grid/printRegionalReport";
import { InfrastructureBriefPrintDocument } from "./InfrastructureBriefPrintDocument";
import { MetricSparkline } from "./MetricSparkline";
import { MopsPanel } from "./MopsPanel";
import { BriefLlmUsage, BriefProgress, useBriefGeneration } from "./BriefPanel";
import { StabilityGauge } from "./StabilityGauge";
import {
  CHANGE_RISK_BANDS, HISTORY_DAYS, INFRASTRUCTURE_METRICS, MOPS_QUERY, STABILITY_DETAILS, changeRisk, changeWindow, openChanges, stabilityBand,
  type ChangeRequestsResponse, type HistoryDays, type ImportResult, type InfrastructureStabilityResponse, type MetricData, type MetricMeta, type StabilityValues,
} from "./infrastructure";

const STABILITY_KEY = ["infrastructure-stability"];
const CHANGES_KEY = ["infrastructure-changes"];
const centralTime = (iso: string) => formatInChicago(iso, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZone: "America/Chicago" });

/** One gauge tile: name and level, the gauge, and the 24-hour value colored by its band. */
function GaugeTile({ meta, data }: { meta: MetricMeta; data?: MetricData }) {
  const band = data ? stabilityBand(data.current.availability) : null;
  return (
    <div className="flex flex-col gap-2 bg-card px-5 pt-4 pb-4">
      <div className="flex items-start justify-between gap-3">
        <span className="text-[10px] font-semibold tracking-[.1em] text-fg-muted uppercase">{meta.name}</span>
        {band && <Badge tone={band.tone}>{band.label}</Badge>}
      </div>
      {data && band ? (
        <>
          <StabilityGauge percent={data.current.availability} name={meta.name} />
          <div className="-mt-2 text-center">
            <strong className={`block font-mono text-3xl font-semibold tabular-nums ${TONE_TEXT[band.tone]}`}>{data.current.availability.toFixed(2)}%</strong>
            <span className="text-[11px] text-fg-muted">
              24 hours through {centralTime(data.latest_at)} · {data.devices} device{data.devices === 1 ? "" : "s"}
            </span>
          </div>
        </>
      ) : (
        <EmptyState icon={Gauge} title="No data" description="Nothing imported in the last 30 days." className="py-8" />
      )}
    </div>
  );
}

/** Devices below 100% over each area's 24-hour window, lowest first, with the AIOps site their SolarWinds alerts map to. */
function LowestDevicesPanel({ data }: { data?: InfrastructureStabilityResponse }) {
  const rows = INFRASTRUCTURE_METRICS.flatMap(meta => (data?.metrics.find(metric => metric.id === meta.id)?.lowest ?? []).map(device => ({ meta, device })));
  return (
    <Panel flush title="Lowest-availability devices" description="Devices and interfaces below 100% in each area's last 24 hours, up to 10 per area">
      {rows.length === 0
        ? <p className="px-5 py-4 text-xs text-fg-muted">{data ? "Every reporting device was at 100% in its last 24 hours." : "Loading…"}</p>
        : (
          <Table minWidth={880}>
            <thead>
              <tr><Th>Area</Th><Th>Device</Th><Th>Site</Th><Th>24-hour availability</Th><Th>Lowest hour</Th><Th>Packet loss</Th></tr>
            </thead>
            <tbody>
              {rows.map(({ meta, device }) => {
                const band = stabilityBand(device.availability);
                return (
                  <tr key={`${meta.id}|${device.node}|${device.interface}`}>
                    <Td className="text-fg-muted">{meta.name}</Td>
                    <Td>
                      <span className="block font-semibold text-fg">{device.node}</span>
                      {device.interface && <span className="text-[11px] text-fg-muted">{device.interface}{device.description && ` · ${device.description}`}</span>}
                    </Td>
                    <Td className={device.site ? "" : "text-fg-muted"}>{device.site ?? "Unmapped"}</Td>
                    <Td><span className={`font-mono tabular-nums ${TONE_TEXT[band.tone]}`}>{device.availability.toFixed(2)}%</span> <span className="text-[11px] text-fg-muted">({device.hours} h)</span></Td>
                    <Td className="font-mono tabular-nums">{device.lowest_availability.toFixed(2)}% <span className="font-sans text-[11px] text-fg-muted">{centralTime(device.lowest_at)}</span></Td>
                    <Td className="font-mono tabular-nums">{device.packet_loss === null ? "—" : `${device.packet_loss.toFixed(2)}%`}</Td>
                  </tr>
                );
              })}
            </tbody>
          </Table>
        )}
    </Panel>
  );
}

// Fit the axis to the plotted range so small changes are visible; a flat series sits mid-height.
const FIT_DOMAIN = ([min, max]: NumberDomain): NumberDomain => {
  const pad = max > min ? (max - min) * 0.15 : 1;
  return [min - pad, max + pad];
};
const dayLabel = (t: number) => formatInChicago(new Date(t), { month: "short", day: "numeric", timeZone: "America/Chicago" });
// Noon UTC is the same calendar day in Central time, so the tooltip shows the right date.
const dayTime = (day: string) => Date.parse(`${day}T12:00:00Z`);

const TREND_COLUMNS = [{ key: "availability", label: "Stability", unit: "%" }, ...STABILITY_DETAILS] as const;

/** A table cell with the 24-hour value over its daily trendline, or a dash when the report table has no such column. */
function TrendCell({ meta, data, days, column }: { meta: MetricMeta; data: MetricData; days: number; column: (typeof TREND_COLUMNS)[number] }) {
  const current = data.current[column.key];
  if (current === null) return <Td className="text-fg-muted">—</Td>;
  // Values are rounded to two decimals for the tooltips.
  const points = data.daily.slice(-days).flatMap(point => {
    const value = point.values[column.key as keyof StabilityValues];
    return value === null ? [] : [{ t: dayTime(point.day), value: Math.round(value * 100) / 100 }];
  });
  return (
    <Td className="min-w-40 align-top">
      <span className="font-mono text-sm font-semibold text-fg tabular-nums">{current.toFixed(2)}{column.unit}</span>
      <MetricSparkline points={points} label={`${meta.name} ${column.label}`} windowStart={points[0]?.t ?? 0} windowEnd={points[points.length - 1]?.t ?? 0}
        period={`daily ${column.label.toLowerCase()} over ${days} days`} formatTime={dayLabel} yDomain={FIT_DOMAIN} />
    </Td>
  );
}

/** An import button: posts the chosen file as multipart `file`, toasts the result, and refreshes `queryKey`. */
function ImportButton<T>({ label, ariaLabel, endpoint, accept, maxMb, queryKey, describe }: {
  label: string; ariaLabel: string; endpoint: string; accept: string; maxMb: number; queryKey: readonly string[]; describe: (result: T) => string;
}) {
  const queryClient = useQueryClient();
  const inputRef = useRef<HTMLInputElement>(null);
  const upload = useMutation({
    mutationFn: (file: File) => {
      const form = new FormData();
      form.append("file", file);
      return api.post<T>(endpoint, form).then(r => r.data);
    },
    onSuccess: result => {
      toast({ tone: "success", title: "Imported", message: describe(result) });
      void queryClient.invalidateQueries({ queryKey });
    },
    onError: error => toast({ tone: "danger", title: "Import failed", message: getApiErrorMessage(error) }),
  });
  const choose = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = "";
    if (!file) return;
    if (file.size > maxMb * 1024 * 1024) {
      toast({ tone: "danger", title: "Import failed", message: `The file must be no more than ${maxMb} MB.` });
      return;
    }
    upload.mutate(file);
  };
  return (
    <>
      <Button size="sm" icon={Upload} loading={upload.isPending} onClick={() => inputRef.current?.click()}>{label}</Button>
      <input ref={inputRef} type="file" accept={accept} aria-label={ariaLabel} onChange={choose} hidden />
    </>
  );
}

/** The imported Helix change calendar, highest risk first. */
function ChangesPanel({ changes }: { changes: UseQueryResult<ChangeRequestsResponse> }) {
  const data = changes.data;
  const count = (label: string) => data?.changes.filter(change => changeRisk(change.risk_level).label === label).length ?? 0;
  return (
    <Panel flush title="Planned changes"
      description={data?.imported_at
        ? `${data.changes.length} change request${data.changes.length === 1 ? "" : "s"} from the Helix change calendar · imported ${formatInChicago(data.imported_at, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZone: "America/Chicago" })}`
        : "Change requests from the Helix change calendar"}
      action={data?.imported_at ? <div className="flex flex-wrap gap-1.5">
        {CHANGE_RISK_BANDS.map(band => <Badge key={band.label} tone={band.tone}>{count(band.label)} {band.label}</Badge>)}
      </div> : undefined}>
      {changes.isError ? <Notice tone="danger" className="m-4">The change calendar could not be loaded: {getApiErrorMessage(changes.error)}</Notice>
        : changes.isPending ? <Skeleton className="m-4 h-24" />
          : !data?.imported_at ? <EmptyState icon={CalendarClock} title="No change calendar" description="Import the Helix change calendar (.csv) to list planned changes." className="py-8" />
            : data.changes.length === 0 ? <EmptyState icon={CalendarClock} title="No planned changes" description="The last imported calendar has no open change requests (Closed and Cancelled are hidden)." className="py-8" />
              : (
                <div className="max-h-[420px] overflow-y-auto">
                  <Table minWidth={880}>
                    <thead><tr><Th>Display ID</Th><Th>Summary</Th><Th>Window (Central)</Th><Th>Status</Th><Th>Risk</Th></tr></thead>
                    <tbody>
                      {data.changes.map(change => {
                        const band = changeRisk(change.risk_level);
                        return (
                          <tr key={change.display_id}>
                            <Td className="font-mono whitespace-nowrap text-fg">{change.display_id}</Td>
                            <Td>{change.summary}</Td>
                            <Td className="whitespace-nowrap tabular-nums">{changeWindow(change)}</Td>
                            <Td className="whitespace-nowrap">{change.status}</Td>
                            <Td className="whitespace-nowrap"><Badge tone={band.tone}>{band.label} · {change.risk_level}</Badge></Td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </Table>
                </div>
              )}
    </Panel>
  );
}

/** AI brief of the stored stability data and change calendar (generated on request, kept for this visit) with PDF export. */
function StabilityBriefPanel({ data, changes, hasMops, canGenerate }: { data?: InfrastructureStabilityResponse; changes?: ChangeRequestsResponse; hasMops: boolean; canGenerate: boolean }) {
  const { ai } = useIntegrations();
  const generation = useBriefGeneration({
    start: "/dashboard/infrastructure-stability/brief",
    status: "/dashboard/infrastructure-stability/brief-status",
    storageKey: "infrastructure_stability_brief_gen_id",
    label: "Infrastructure stability brief",
    mapStages: ["map"],
    unit: "evidence records",
    refresh: STABILITY_KEY,
    pollIntervalMs: 1000,
    persistLastProgress: false,
  });
  const brief = generation.progress?.brief ?? null;
  const generatedAt = generation.progress?.generated_at ?? null;
  // MOPs alone can also produce a brief; the server checks, so the button stays enabled whenever it might succeed.
  const hasData = (data?.metrics.length ?? 0) > 0 || (changes?.changes.length ?? 0) > 0 || hasMops;

  return (
    <Panel
      title={<span className="inline-flex items-center gap-2"><Sparkles className="size-4 text-accent-cyan" aria-hidden />AI stability brief</span>}
      description="Written by the configured AI from stored stability data, the change calendar, and Intrusive MOPs, with likely contributors drawn from AIOps RCA alerts, fiber incidents, NWS weather, and Operational Emails you can view; shift logs you can view only corroborate those records and are not shown. It is not saved to the database or browser session storage; it remains in this panel while the view is open. Export it as a PDF to keep it."
      action={<div className="flex flex-wrap gap-2">
        <Button size="sm" icon={FileDown} disabled={!brief} title={brief ? undefined : "Generate a brief before exporting."}
          onClick={() => printRegionalReport("NOC IFC Infrastructure Stability Brief " + formatInChicago(new Date(), { year: "numeric", month: "2-digit", day: "2-digit", timeZone: "America/Chicago" }))}>
          Export PDF
        </Button>
        {canGenerate && (
          <Button size="sm" icon={Sparkles} loading={generation.running} disabled={!ai || !hasData}
            title={!ai ? AI_OFF : !hasData ? "Import a stability report or change calendar first." : undefined} onClick={generation.start}>
            {generation.running ? "Generating" : brief ? "Regenerate brief" : "Generate brief"}
          </Button>
        )}
      </div>}>
      <div aria-busy={generation.running}>
        {generation.running && <div className="mb-3"><BriefProgress generation={generation} /></div>}
        {generation.progress?.llm_usage && (
          <BriefLlmUsage usage={generation.progress.llm_usage} label="Infrastructure stability brief" />
        )}
        {generation.failure && !generation.running && (
          <Notice tone="danger" className="mb-4">Generation failed: {generation.failure}</Notice>
        )}
        <p role="status" aria-live="polite" className="mb-2 text-[11px] text-fg-muted">
          {generation.running ? "Generating the infrastructure brief…" : ""}
        </p>
        {brief
          ? <section aria-label="AI-generated infrastructure brief" className="max-w-[1000px] text-[13px] leading-6 text-fg-secondary [&_h2]:text-fg [&_h3]:text-fg [&_strong]:text-fg"><MarkdownContent content={brief} /></section>
          : !generation.running && (!ai
            ? <AiOffState inline />
            : <p className="text-xs text-fg-muted">{canGenerate ? "Generate a brief to summarize the last 24 hours, daily trends, and planned changes. Export PDF is enabled when it completes." : "No brief has been generated in this session."}</p>)}
      </div>
      {brief && generatedAt && data && changes && (
        <InfrastructureBriefPrintDocument data={data} changes={changes} brief={brief} generatedAt={generatedAt} />
      )}
    </Panel>
  );
}

/** Infrastructure stability from the imported SolarWinds report (a 24-hour gauge per area, then daily trends), the Helix change calendar, and the AI brief. */
export function InfrastructureTab({ canImport, canGenerate, canReadEmail }: { canImport: boolean; canGenerate: boolean; canReadEmail: boolean }) {
  const [days, setDays] = useState<HistoryDays>("7");
  const stability = useQuery({
    queryKey: STABILITY_KEY,
    queryFn: () => api.get<InfrastructureStabilityResponse>("/dashboard/infrastructure-stability").then(r => r.data),
    refetchInterval: 60000,
  });
  const changes = useQuery({
    queryKey: CHANGES_KEY,
    queryFn: () => api.get<ChangeRequestsResponse>("/dashboard/infrastructure-changes").then(r => r.data),
    select: openChanges,
    refetchInterval: 60000,
  });
  const mops = useQuery(MOPS_QUERY);
  const dataFor = (meta: MetricMeta) => stability.data?.metrics.find(metric => metric.id === meta.id);

  return (
    <div className="grid gap-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-[11px] text-fg-muted">Hourly per-device availability from the SolarWinds &ldquo;Stability over last 24 Hours&rdquo; report (re-importing a device&rsquo;s hour replaces it; 90 days are kept) and planned changes from the Helix change calendar (each import replaces the calendar).</p>
        {canImport && (
          <div className="flex flex-wrap gap-2">
            <ImportButton<ImportResult> label="Import stability report" ariaLabel="Import SolarWinds stability report" endpoint="/dashboard/infrastructure-stability/import"
              accept=".xlsx,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" maxMb={20} queryKey={STABILITY_KEY}
              describe={result => `${result.samples} hourly samples from ${result.devices} devices for ${result.metrics.length} metrics.`} />
            <ImportButton<{ changes: number }> label="Import Helix calendar" ariaLabel="Import Helix change calendar" endpoint="/dashboard/infrastructure-changes/import"
              accept=".csv,text/csv" maxMb={2} queryKey={CHANGES_KEY} describe={result => `${result.changes} change request${result.changes === 1 ? "" : "s"} from the Helix calendar.`} />
          </div>
        )}
      </div>
      {stability.isError && <Notice tone="danger">Stability data could not be loaded: {getApiErrorMessage(stability.error)}</Notice>}

      <section aria-label="Stability over the last 24 hours" className="grid gap-px border border-line bg-line md:grid-cols-2 xl:grid-cols-4">
        {INFRASTRUCTURE_METRICS.map(meta => stability.isPending
          ? <Skeleton key={meta.id} className="h-64 rounded-none" />
          : <GaugeTile key={meta.id} meta={meta} data={dataFor(meta)} />)}
      </section>

      <Panel flush title="Daily trends" description={`Daily averages in Central time over the last ${days} days`}
        action={<SegmentedControl options={HISTORY_DAYS} value={days} onChange={setDays} label="History range" />}>
        <Table minWidth={880}>
          <thead>
            <tr>
              <Th>Area</Th>
              {TREND_COLUMNS.map(column => <Th key={column.key}>{column.label}</Th>)}
            </tr>
          </thead>
          <tbody>
            {INFRASTRUCTURE_METRICS.map(meta => {
              const data = dataFor(meta);
              return (
                <tr key={meta.id}>
                  <Td className="align-top">
                    <span className="block font-semibold text-fg">{meta.name}</span>
                    <span className="text-[11px] text-fg-muted">{meta.description}</span>
                  </Td>
                  {data
                    ? TREND_COLUMNS.map(column => <TrendCell key={column.key} meta={meta} data={data} days={Number(days)} column={column} />)
                    : <Td colSpan={TREND_COLUMNS.length} className="text-fg-muted">{stability.isPending ? "Loading…" : "No data imported in the last 30 days."}</Td>}
                </tr>
              );
            })}
          </tbody>
        </Table>
      </Panel>

      <LowestDevicesPanel data={stability.data} />

      <ChangesPanel changes={changes} />

      <MopsPanel canManage={canImport} canSuggest={canImport && canReadEmail} />

      <StabilityBriefPanel data={stability.data} changes={changes.data} hasMops={(mops.data?.length ?? 0) > 0} canGenerate={canGenerate} />
    </div>
  );
}
