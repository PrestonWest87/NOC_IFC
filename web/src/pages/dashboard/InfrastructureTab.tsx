import { useRef, useState, type ChangeEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FileDown, Gauge, Sparkles, Upload } from "lucide-react";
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
import { StabilityGauge } from "./StabilityGauge";
import {
  HISTORY_DAYS, INFRASTRUCTURE_METRICS, STABILITY_DETAILS, stabilityBand,
  type HistoryDays, type ImportResult, type InfrastructureStabilityResponse, type MetricData, type MetricMeta, type StabilityValues,
} from "./infrastructure";

const STABILITY_KEY = ["infrastructure-stability"];
const MAX_IMPORT_BYTES = 5 * 1024 * 1024;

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
              24 hours through {formatInChicago(data.latest_at, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZone: "America/Chicago" })}
            </span>
          </div>
        </>
      ) : (
        <EmptyState icon={Gauge} title="No data" description="Nothing imported in the last 30 days." className="py-8" />
      )}
    </div>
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

/** "Import report" button: posts the SolarWinds stability export (.xlsx) and refreshes the tab. */
function ImportButton() {
  const queryClient = useQueryClient();
  const inputRef = useRef<HTMLInputElement>(null);
  const upload = useMutation({
    mutationFn: (file: File) => {
      const form = new FormData();
      form.append("file", file);
      return api.post<ImportResult>("/dashboard/infrastructure-stability/import", form).then(r => r.data);
    },
    onSuccess: result => {
      toast({ tone: "success", title: "Report imported", message: `${result.samples} hourly samples for ${result.metrics.length} metrics.` });
      void queryClient.invalidateQueries({ queryKey: STABILITY_KEY });
    },
    onError: error => toast({ tone: "danger", title: "Import failed", message: getApiErrorMessage(error) }),
  });
  const choose = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = "";
    if (!file) return;
    if (file.size > MAX_IMPORT_BYTES) {
      toast({ tone: "danger", title: "Import failed", message: "The report file must be no more than 5 MB." });
      return;
    }
    upload.mutate(file);
  };
  return (
    <>
      <Button size="sm" icon={Upload} loading={upload.isPending} onClick={() => inputRef.current?.click()}>Import report</Button>
      <input ref={inputRef} type="file" accept=".xlsx,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        aria-label="Import SolarWinds stability report" onChange={choose} hidden />
    </>
  );
}

/** AI brief of the stored stability data (generated on request, kept for this visit) with PDF export. */
function StabilityBriefPanel({ data, canGenerate }: { data?: InfrastructureStabilityResponse; canGenerate: boolean }) {
  const { ai } = useIntegrations();
  const [generated, setGenerated] = useState<{ brief: string; at: string } | null>(null);
  const brief = generated?.brief;
  const hasData = (data?.metrics.length ?? 0) > 0;
  const generate = useMutation({
    mutationFn: () => api.post<{ brief: string }>("/dashboard/infrastructure-stability/brief").then(r => r.data.brief),
    onSuccess: text => setGenerated({ brief: text, at: new Date().toISOString() }),
    onError: error => toast({ tone: "danger", title: "Infrastructure brief not generated", message: getApiErrorMessage(error, "Check the AI configuration.") }),
  });

  return (
    <Panel
      title={<span className="inline-flex items-center gap-2"><Sparkles className="size-4 text-accent-cyan" aria-hidden />AI stability brief</span>}
      description="Written by the configured AI from the stored stability data. It is not saved; export it as a PDF to keep it."
      action={<div className="flex flex-wrap gap-2">
        <Button size="sm" icon={FileDown} disabled={!brief} title={brief ? undefined : "Generate a brief before exporting."}
          onClick={() => printRegionalReport(`NOC IFC Infrastructure Stability Brief ${formatInChicago(new Date(), { year: "numeric", month: "2-digit", day: "2-digit", timeZone: "America/Chicago" })}`)}>
          Export PDF
        </Button>
        {canGenerate && (
          <Button size="sm" icon={Sparkles} loading={generate.isPending} disabled={!ai || !hasData}
            title={!ai ? AI_OFF : !hasData ? "Import a stability report first." : undefined} onClick={() => generate.mutate()}>
            {brief ? "Regenerate brief" : "Generate brief"}
          </Button>
        )}
      </div>}>
      <div aria-busy={generate.isPending}>
        <p role="status" aria-live="polite" className="mb-2 text-[11px] text-fg-muted">{generate.isPending ? "Generating the infrastructure brief…" : ""}</p>
        {brief
          ? <section aria-label="AI-generated infrastructure brief" className="max-w-[1000px] text-[13px] leading-6 text-fg-secondary [&_h2]:text-fg [&_h3]:text-fg [&_strong]:text-fg"><MarkdownContent content={brief} /></section>
          : !ai ? <AiOffState inline />
            : <p className="text-xs text-fg-muted">{canGenerate ? "Generate a brief to summarize the last 24 hours and daily trends. Export PDF is enabled when it completes." : "No brief has been generated in this session."}</p>}
      </div>
      {generated && data && <InfrastructureBriefPrintDocument data={data} brief={generated.brief} generatedAt={generated.at} />}
    </Panel>
  );
}

/** Infrastructure stability from the imported SolarWinds report: a 24-hour gauge per area, then daily trends. */
export function InfrastructureTab({ canImport, canGenerate }: { canImport: boolean; canGenerate: boolean }) {
  const [days, setDays] = useState<HistoryDays>("7");
  const stability = useQuery({
    queryKey: STABILITY_KEY,
    queryFn: () => api.get<InfrastructureStabilityResponse>("/dashboard/infrastructure-stability").then(r => r.data),
    refetchInterval: 60000,
  });
  const dataFor = (meta: MetricMeta) => stability.data?.metrics.find(metric => metric.id === meta.id);

  return (
    <div className="grid gap-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-[11px] text-fg-muted">Hourly availability from the SolarWinds &ldquo;Stability over last 24 Hours&rdquo; report. Re-importing an hour replaces it.</p>
        {canImport && <ImportButton />}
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

      <StabilityBriefPanel data={stability.data} canGenerate={canGenerate} />
    </div>
  );
}
