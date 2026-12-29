import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Clock, FileDown, RefreshCw, Send } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Field, Input } from "../../components/ui/Form";
import { Notice } from "../../components/ui/Badge";
import { EmptyState } from "../../components/ui/Data";
import { MarkdownContent } from "../../components/MarkdownContent";
import api, { getApiErrorMessage } from "../../utils/api";
import { formatInChicago } from "../../utils/timezone";
import { toast } from "../../utils/toast";
import { BRIEFS_KEY } from "./briefs";
import { AI_OFF, EMAIL_OFF, useIntegrations } from "../../hooks/useSystemStatus";
import { AiOffState } from "../../components/AiOffState";
import { ReportPrintDocument } from "../../components/ReportPrintDocument";
import { DEFAULT_BRANDING, useBranding } from "../../utils/branding";
import { stripReportEmojis } from "../../utils/reportText";
import { printReport } from "../reporting/printReport";

type LlmUsage = {
  provider?: string;
  model?: string;
  cache_bypassed?: boolean;
  completion_calls?: number;
  prompt_tokens?: number | null;
  completion_tokens?: number | null;
  total_tokens?: number | null;
  reasoning_tokens?: number | null;
  cached_prompt_tokens?: number | null;
  last_finish_reason?: string | null;
};
type Progress = {
  stage?: string;
  status?: string;
  message?: string;
  percent?: number;
  processed_items?: number;
  total_items?: number;
  llm_usage?: LlmUsage | null;
  brief?: string | null;
  generated_at?: string | null;
  error?: string | null;
};
type Kind = "unified" | "global" | "internal" | "readiness";
export const READINESS_BRIEF_KEY = ["resources-readiness-brief"];

/** `refresh` is the query that holds the saved brief, refetched when generation completes. */
type Generation = {
  start: string;
  status: string;
  storageKey: string;
  label: string;
  mapStages: string[];
  unit: string;
  refresh: readonly unknown[];
  pollIntervalMs?: number;
  persistLastProgress?: boolean;
};
const GENERATION: Record<Kind, Generation> = {
  unified: { start: "/dashboard/generate-unified-brief", status: "/dashboard/brief-generation-status", storageKey: "brief_gen_id", label: "Unified risk brief", mapStages: ["cyber_map", "phys_map"], unit: "items", refresh: BRIEFS_KEY },
  global: { start: "/dashboard/generate-global-brief", status: "/dashboard/global-brief-generation-status", storageKey: "global_brief_gen_id", label: "Global threat brief", mapStages: ["cyber_map"], unit: "items", refresh: BRIEFS_KEY, pollIntervalMs: 1000 },
  internal: { start: "/dashboard/generate-internal-brief", status: "/dashboard/internal-brief-generation-status", storageKey: "internal_brief_gen_id", label: "Internal asset risk brief", mapStages: ["map"], unit: "assets", refresh: BRIEFS_KEY },
  readiness: { start: "/resources/readiness-brief/generate", status: "/resources/readiness-brief/status", storageKey: "readiness_brief_gen_id", label: "Readiness brief", mapStages: [], unit: "items", refresh: READINESS_BRIEF_KEY },
};
const FINISHED = ["complete", "error"];

export const fiberIncidentBriefKey = (incidentId: number) => ["fiber-incidents", "brief", incidentId] as const;
/** One fiber incident's brief; the generation id is kept per incident so polling resumes on that incident's dialog. */
export const fiberIncidentGeneration = (incidentId: number): Generation => ({
  start: `/fiber-incidents/${incidentId}/brief/generate`, status: "/fiber-incidents/brief/status", storageKey: `fiber_brief_gen_id_${incidentId}`,
  label: "Incident brief", mapStages: [], unit: "items", refresh: fiberIncidentBriefKey(incidentId),
});

/**
 * Start a background brief generation and poll its progress every 2 seconds. The generation id is kept in
 * sessionStorage so polling resumes after navigating away and back.
 */
export function useBriefGeneration(config: Generation) {
  const queryClient = useQueryClient();
  const lastProgressKey = `${config.storageKey}_last_progress`;
  const persistLastProgress = config.persistLastProgress !== false;
  const [generationId, setGenerationId] = useState<string | null>(() => sessionStorage.getItem(config.storageKey));
  const [failure, setFailure] = useState<string | null>(null);
  const [lastProgress, setLastProgress] = useState<Progress | null>(() => {
    if (!persistLastProgress) return null;
    try {
      const saved = sessionStorage.getItem(lastProgressKey);
      return saved ? JSON.parse(saved) as Progress : null;
    } catch {
      return null;
    }
  });
  useEffect(() => {
    if (!persistLastProgress) sessionStorage.removeItem(lastProgressKey);
  }, [lastProgressKey, persistLastProgress]);

  const finish = () => {
    sessionStorage.removeItem(config.storageKey);
    setGenerationId(null);
  };

  const progress = useQuery({
    queryKey: ["brief-generation", config.storageKey, generationId],
    enabled: generationId !== null,
    refetchInterval: config.pollIntervalMs ?? 2000,
    retry: false,
    queryFn: async () => {
      try {
        const { data } = await api.get<Progress>(config.status, { params: { generation_id: generationId } });
        if (data.status === "unknown" || FINISHED.includes(data.stage ?? "")) {
          finish();
          if (FINISHED.includes(data.stage ?? "")) {
            setLastProgress(data);
            if (persistLastProgress) sessionStorage.setItem(lastProgressKey, JSON.stringify(data));
            else sessionStorage.removeItem(lastProgressKey);
          }
          if (data.stage === "complete") {
            queryClient.invalidateQueries({ queryKey: config.refresh });
            toast({ tone: "success", title: `${config.label} generated` });
          } else if (data.stage === "error") {
            setFailure(data.message || "Unknown error");
            toast({ tone: "danger", title: `${config.label} failed`, message: data.message });
          }
        }
        return data;
      } catch (error) {
        finish();
        throw error;
      }
    },
  });

  const start = useMutation({
    mutationFn: () => api.post<{ generation_id?: string }>(config.start).then(r => r.data),
    onSuccess: data => {
      setFailure(null);
      if (!data.generation_id) return;
      setLastProgress(null);
      sessionStorage.removeItem(lastProgressKey);
      sessionStorage.setItem(config.storageKey, data.generation_id);
      setGenerationId(data.generation_id);
    },
    onError: error => toast({ tone: "danger", title: `${config.label} did not start`, message: getApiErrorMessage(error) }),
  });

  const running = generationId !== null || start.isPending;
  const current = running ? progress.data : lastProgress;
  return { running, progress: current, failure, start: () => start.mutate(), config };
}

/** Live progress bar for a running generation. */
export function BriefProgress({ generation }: { generation: ReturnType<typeof useBriefGeneration> }) {
  const { progress } = generation;
  const percent = Math.max(0, Math.min(100, progress?.percent ?? 0));
  const counted = progress && generation.config.mapStages.includes(progress.stage ?? "");
  return (
    <div className="grid gap-1.5 rounded-sm border border-line bg-canvas/50 p-3">
      <div className="flex items-center justify-between text-xs">
        <span className="text-fg">{progress?.message || "Starting generation…"}</span>
        <span className="font-mono text-fg-secondary">{percent}%</span>
      </div>
      <div role="progressbar" aria-label={`${generation.config.label} progress`} aria-valuemin={0} aria-valuemax={100} aria-valuenow={percent}
        className="h-1.5 overflow-hidden rounded-full bg-surface-raised">
        <div className="h-full bg-accent-cyan transition-[width] duration-500" style={{ width: `${percent}%` }} />
      </div>
      {counted && <p className="text-[11px] text-fg-muted">Processed {progress?.processed_items ?? 0} of {progress?.total_items ?? 0} {generation.config.unit}</p>}
    </div>
  );
}

export function BriefLlmUsage({ usage, label = "Global brief" }: { usage: LlmUsage; label?: string }) {
  if (!usage.completion_calls) return null;
  const formatTokens = (value: number | null | undefined) =>
    value == null ? "Not reported" : value.toLocaleString();
  const metrics = [
    ["Completion calls", usage.completion_calls.toLocaleString()],
    ["Prompt tokens", formatTokens(usage.prompt_tokens)],
    ["Completion tokens", formatTokens(usage.completion_tokens)],
    ["Total tokens", formatTokens(usage.total_tokens)],
    ["Reasoning tokens", formatTokens(usage.reasoning_tokens)],
    ["Cached prompt tokens", formatTokens(usage.cached_prompt_tokens)],
  ];

  return (
    <section aria-label={`${label} LLM usage`} className="mb-4 rounded-sm border border-line bg-canvas/50 p-3">
      <div className="mb-2 flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-xs font-semibold text-fg">{label} · LLM usage</h3>
        <span className="break-all font-mono text-[11px] text-fg-muted">
          {[usage.provider, usage.model].filter(Boolean).join(" / ")}
        </span>
      </div>
      <dl className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
        {metrics.map(([label, value]) => (
          <div key={label} className="min-w-0">
            <dt className="text-[10px] text-fg-muted">{label}</dt>
            <dd className="text-xs font-medium text-fg-secondary">{value}</dd>
          </div>
        ))}
      </dl>
      <p className="mt-2 text-[10px] text-fg-muted">
        {usage.cache_bypassed ? "Response cache bypassed for this run. " : ""}
        Token counts and reasoning-token counts are shown only when reported by the provider; reasoning text is not exposed here.
        {usage.last_finish_reason && <> Last finish reason: <span className="font-mono">{usage.last_finish_reason}</span>.</>}
      </p>
    </section>
  );
}

/** One AI brief: generation control with live progress, the Markdown content, and (with the dispatch grant) a broadcast form. */
export function BriefPanel({ kind, title, description, eyebrow, content, generatedAt, canGenerate, canBroadcast, broadcastEndpoint, emptyMessage }: {
  kind: Kind;
  title: string;
  description: ReactNode;
  eyebrow?: string;
  content?: string | null;
  generatedAt?: string | null;
  canGenerate: boolean;
  canBroadcast: boolean;
  broadcastEndpoint?: string;
  emptyMessage: string;
}) {
  const generation = useBriefGeneration(GENERATION[kind]);
  const { ai } = useIntegrations();
  const branding = useBranding().data ?? DEFAULT_BRANDING;
  const printable = kind === "unified" || kind === "global";
  const cleanContent = stripReportEmojis(content);
  const department = kind === "global"
    ? branding.department_names.situational_awareness
    : branding.department_names.operations;

  return (
    <div className="grid gap-5">
      <Panel
        title={<>{eyebrow && <span className="mb-1.5 block text-[10px] font-semibold tracking-[.14em] text-accent-cyan uppercase">{eyebrow}</span>}{title}</>}
        description={description}
        action={<div className="flex flex-wrap gap-2">
          {printable && cleanContent && <Button size="sm" icon={FileDown}
            onClick={() => printReport(`${branding.application_name} · ${title}`)}>Export PDF</Button>}
          {canGenerate && <Button size="sm" icon={RefreshCw} loading={generation.running} disabled={!ai} title={ai ? undefined : AI_OFF} onClick={generation.start}>{generation.running ? "Generating" : "Regenerate"}</Button>}
        </div>}
      >
        {generation.running && <div className="mb-4"><BriefProgress generation={generation} /></div>}
        {kind === "global" && generation.progress?.llm_usage && <BriefLlmUsage usage={generation.progress.llm_usage} label="Global threat brief" />}
        {generation.failure && !generation.running && <Notice tone="danger" className="mb-4">Generation failed: {generation.failure}</Notice>}
        {cleanContent ? (
          <>
            <p className="mb-3 inline-flex items-center gap-1.5 text-[11px] text-fg-muted">
              <Clock className="size-3.5" aria-hidden />Generated {generatedAt ? formatInChicago(generatedAt) : "at an unknown time"}
            </p>
            <div className="max-w-[900px] text-[13px] leading-6 text-fg-secondary [&_h2]:text-fg [&_h3]:text-fg [&_h4]:text-fg [&_strong]:text-fg">
              <MarkdownContent content={cleanContent} />
            </div>
          </>
        ) : !generation.running && (ai ? <EmptyState title="No brief yet" description={emptyMessage} /> : <AiOffState />)}
      </Panel>
      {printable && cleanContent && <ReportPrintDocument title={title} department={department} content={cleanContent} generatedAt={generatedAt} />}
      {canBroadcast && broadcastEndpoint && cleanContent && <BroadcastForm endpoint={broadcastEndpoint} label={generation.config.label} />}
    </div>
  );
}

/** Email the current brief to one or more recipients (server-side formatting). */
function BroadcastForm({ endpoint, label }: { endpoint: string; label: string }) {
  const [email, setEmail] = useState("");
  const { email: emailOn } = useIntegrations();
  const send = useMutation({
    mutationFn: () => api.post<{ status?: string; message?: string }>(endpoint, { email }).then(r => r.data),
    onSuccess: data => data.status === "ok"
      ? toast({ tone: "success", title: `${label} sent`, message: `Sent to ${email}` })
      : toast({ tone: "danger", title: "Broadcast failed", message: data.message || "Unknown error" }),
    onError: error => toast({ tone: "danger", title: "Broadcast failed", message: getApiErrorMessage(error) }),
  });
  return (
    <Panel title={<span className="inline-flex items-center gap-2"><Send className="size-4 text-fg-muted" aria-hidden />Broadcast</span>} description={`Email the current ${label.toLowerCase()}.`}>
      <form className="flex max-w-2xl flex-col gap-3 sm:flex-row sm:items-end" onSubmit={(event: FormEvent) => { event.preventDefault(); send.mutate(); }}>
        <Field label="Recipients" hint="Separate multiple addresses with commas." className="flex-1">
          <Input value={email} onChange={e => setEmail(e.target.value)} placeholder="noc@example.com" autoComplete="email" required />
        </Field>
        <Button type="submit" variant="primary" icon={Send} loading={send.isPending} disabled={!email.trim() || !emailOn} title={emailOn ? undefined : EMAIL_OFF} className="sm:mb-[22px]">Send</Button>
      </form>
    </Panel>
  );
}
