import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FileDown, FilePlus2, FileSearch, RotateCcw, Save, Search, Sparkles } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Badge, Notice } from "../../components/ui/Badge";
import { EmptyState, SegmentedControl } from "../../components/ui/Data";
import { Field, Input, Select, Textarea } from "../../components/ui/Form";
import api, { getApiErrorMessage } from "../../utils/api";
import { useAuth } from "../../utils/AuthContext";
import { scoreTone } from "../../utils/score";
import { formatDateInChicago, formatInChicago } from "../../utils/timezone";
import { toast } from "../../utils/toast";
import { EmailForm, ReportBody, type StatusReply } from "./shared";
import { AI_OFF, useIntegrations } from "../../hooks/useSystemStatus";
import { AiOffState } from "../../components/AiOffState";
import { ReportPrintDocument } from "../../components/ReportPrintDocument";
import { BRANDING_DEPARTMENTS, DEFAULT_BRANDING, useBranding } from "../../utils/branding";
import { stripReportEmojis } from "../../utils/reportText";
import { printReport } from "./printReport";

/** One `/reporting/search-articles` match (the server returns the top 30, summaries cut to 300 characters). */
type Article = { id: number; title: string; source: string; score: number; published_date: string | null; summary: string; category: string };
type Progress = { stage?: string; message?: string; percent?: number };
type GenerationStatus = { status: "ok" | "error" | "in_progress"; content?: string; message?: string; progress?: Progress };

const DEPTHS = [{ id: "1", label: "1 day" }, { id: "3", label: "3 days" }, { id: "7", label: "7 days" }, { id: "14", label: "14 days" }, { id: "30", label: "30 days" }] as const;
const DEFAULT_OBJECTIVE = "Write an evidence-based intelligence assessment explaining the threat, its operational significance to the target, confidence and gaps, and prioritized defensive actions.";
// The status endpoint hands a finished report over once, so the id and the result are kept for the session.
const GENERATION_KEY = "custom_report_gen_id";
const CONTENT_KEY = "custom_report_content";

const defaultTitle = () => `Custom Report - ${formatInChicago(new Date())}`;

/** Search articles, pick sources, and generate an AI report; save it to the Shared Library or email it. */
export function ReportBuilderTab({ canGenerate, canDispatch, canSave }: { canGenerate: boolean; canDispatch: boolean; canSave: boolean }) {
  const [content, setContent] = useState(() => {
    const saved = sessionStorage.getItem(CONTENT_KEY);
    if (!saved) return null;
    const cleaned = stripReportEmojis(saved);
    sessionStorage.setItem(CONTENT_KEY, cleaned);
    return cleaned;
  });
  const finish = (report: string) => {
    const cleaned = stripReportEmojis(report);
    sessionStorage.setItem(CONTENT_KEY, cleaned);
    setContent(cleaned);
  };
  const reset = () => {
    sessionStorage.removeItem(CONTENT_KEY);
    setContent(null);
  };

  return content
    ? <ReportResult content={content} canDispatch={canDispatch} canSave={canSave} onReset={reset} />
    : <Builder canGenerate={canGenerate} onFinished={finish} />;
}

function Builder({ canGenerate, onFinished }: { canGenerate: boolean; onFinished: (content: string) => void }) {
  const { ai } = useIntegrations();
  const { user } = useAuth();
  const [target, setTarget] = useState("");
  const [days, setDays] = useState<string>("7");
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [analyst, setAnalyst] = useState(user?.full_name || user?.username || "");
  const [objective, setObjective] = useState(DEFAULT_OBJECTIVE);
  const [generationId, setGenerationId] = useState(() => sessionStorage.getItem(GENERATION_KEY));

  const search = useMutation({
    mutationFn: () => api.post<{ status: string; message?: string; articles: Article[] }>("/reporting/search-articles", { target: target.trim(), days_back: Number(days) }).then(r => r.data),
    onSuccess: data => setSelected(new Set(data.articles.map(article => article.id))),
  });
  const articles = search.data?.status === "ok" ? search.data.articles : [];
  const searchError = search.isError ? getApiErrorMessage(search.error, "The search failed.") : search.data?.status === "error" ? search.data.message || "The search failed." : null;

  const stopPolling = () => {
    sessionStorage.removeItem(GENERATION_KEY);
    setGenerationId(null);
  };
  const progress = useQuery({
    queryKey: ["custom-report-generation", generationId],
    enabled: generationId !== null,
    refetchInterval: 2000,
    retry: false,
    queryFn: async () => {
      const { data } = await api.get<GenerationStatus>("/reporting/generate-custom-status", { params: { generation_id: generationId } });
      if (data.status === "ok") {
        stopPolling();
        toast({ tone: "success", title: "Report generated" });
        onFinished(data.content ?? "");
      } else if (data.status === "error") {
        stopPolling();
        toast({ tone: "danger", title: "Report not generated", message: data.message || "Generation failed." });
      }
      return data;
    },
  });

  const generate = useMutation({
    mutationFn: () => api.post<StatusReply & { generation_id?: string }>("/reporting/generate-custom", {
      article_ids: [...selected], target: target.trim(), days_back: Number(days),
      objective: objective.trim() || DEFAULT_OBJECTIVE, analyst: analyst.trim() || "Unknown",
    }).then(r => r.data),
    onSuccess: data => {
      if (data.status !== "started" || !data.generation_id) {
        toast({ tone: "danger", title: "Report not started", message: data.message || "Generation failed." });
        return;
      }
      sessionStorage.setItem(GENERATION_KEY, data.generation_id);
      setGenerationId(data.generation_id);
    },
    onError: error => toast({ tone: "danger", title: "Report not started", message: getApiErrorMessage(error, "Generation failed.") }),
  });

  if (generationId) {
    const percent = Math.max(0, Math.min(100, progress.data?.progress?.percent ?? 0));
    return (
      <Panel title="Generating report" description="You can leave this page; the report keeps generating and appears here when you return.">
        <div className="grid gap-1.5" aria-live="polite">
          <div className="flex items-center justify-between text-xs">
            <span className="text-fg">{progress.data?.progress?.message || "Starting generation…"}</span>
            <span className="font-mono text-fg-secondary">{percent}%</span>
          </div>
          <div role="progressbar" aria-label="Report generation progress" aria-valuemin={0} aria-valuemax={100} aria-valuenow={percent} className="h-1.5 overflow-hidden rounded-full bg-surface-raised">
            <div className="h-full bg-accent-cyan transition-[width] duration-500" style={{ width: `${percent}%` }} />
          </div>
          {progress.isError && <Notice tone="warning" className="mt-2">{getApiErrorMessage(progress.error, "Progress is unavailable; retrying.")}</Notice>}
        </div>
      </Panel>
    );
  }

  const submitSearch = (event: FormEvent) => {
    event.preventDefault();
    if (target.trim()) search.mutate();
  };
  const toggle = (id: number) => setSelected(current => {
    const next = new Set(current);
    if (!next.delete(id)) next.add(id);
    return next;
  });
  const allSelected = articles.length > 0 && selected.size === articles.length;

  return (
    <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 xl:grid-cols-[minmax(0,1.4fr)_minmax(340px,.6fr)]">
      <div className="grid gap-5">
        <Panel title="Sources" description="Matches article titles and summaries. Separate terms with spaces, commas, or semicolons and quote phrases; any term matches.">
          <form onSubmit={submitSearch} className="grid gap-3">
            <div className="flex flex-col gap-3 sm:flex-row">
              <label className="relative flex-1">
                <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-muted" aria-hidden />
                <Input type="search" value={target} onChange={e => setTarget(e.target.value)} maxLength={500} aria-label="Search terms"
                  placeholder={'LockBit, APT29, "critical infrastructure"'} className="pl-9" />
              </label>
              <Button type="submit" variant="primary" icon={FileSearch} loading={search.isPending} disabled={!target.trim()}>Search</Button>
            </div>
            <div className="flex items-center gap-3 text-[11px] text-fg-muted">
              Look back <SegmentedControl label="Look back" options={DEPTHS} value={days} onChange={setDays} />
            </div>
            {searchError && <Notice tone="danger">{searchError}</Notice>}
          </form>
        </Panel>

        {search.data?.status === "ok" && (
          <Panel flush title={`${articles.length} ${articles.length === 1 ? "match" : "matches"}`} description={articles.length ? `${selected.size} selected for the report · top 30 by relevance` : undefined}
            action={articles.length > 0 && <Button size="sm" variant="ghost" onClick={() => setSelected(new Set(allSelected ? [] : articles.map(article => article.id)))}>{allSelected ? "Select none" : "Select all"}</Button>}>
            {articles.length === 0
              ? <EmptyState icon={FileSearch} title="No matching articles" description="Try other terms or look further back." />
              : (
                <ul className="max-h-[60vh] divide-y divide-line overflow-y-auto">
                  {articles.map(article => (
                    <li key={article.id}>
                      <label className="flex cursor-pointer items-start gap-3 px-5 py-3 transition-colors hover:bg-surface-raised/40">
                        <input type="checkbox" checked={selected.has(article.id)} onChange={() => toggle(article.id)} className="mt-0.5 size-4 shrink-0 accent-accent-cyan" />
                        <span className="grid min-w-0 flex-1 gap-1">
                          <span className="flex items-start gap-2">
                            <Badge tone={scoreTone(article.score)} className="mt-px shrink-0 font-mono">{Math.round(article.score)}</Badge>
                            <span className="text-xs font-semibold text-fg">{article.title}</span>
                          </span>
                          <span className="text-[11px] text-fg-muted">{[article.source, formatDateInChicago(article.published_date, ""), article.category].filter(Boolean).join(" · ")}</span>
                          {article.summary && <span className="line-clamp-2 text-[11px] text-fg-secondary">{article.summary}</span>}
                        </span>
                      </label>
                    </li>
                  ))}
                </ul>
              )}
          </Panel>
        )}
      </div>

      <Panel title="Report brief" description="What the AI should write, and who it is attributed to.">
        <form className="grid gap-3" onSubmit={event => { event.preventDefault(); if (selected.size) generate.mutate(); }}>
          <Field label="Analyst">
            <Input value={analyst} onChange={e => setAnalyst(e.target.value)} maxLength={120} placeholder="Your name" />
          </Field>
          <Field label="Objective" hint={objective.length > 3600 ? `${objective.length.toLocaleString()} / 4,000` : undefined}>
            <Textarea value={objective} onChange={e => setObjective(e.target.value)} rows={6} maxLength={4000} />
          </Field>
          {canGenerate && !ai && <AiOffState inline />}
          {canGenerate
            ? (
              <Button type="submit" variant="primary" icon={Sparkles} loading={generate.isPending} disabled={selected.size === 0 || !ai} title={ai ? undefined : AI_OFF}>
                {selected.size ? `Generate from ${selected.size} ${selected.size === 1 ? "article" : "articles"}` : "Select articles to generate"}
              </Button>
            )
            : <Notice tone="info">Your current access lets you search articles but not generate reports.</Notice>}
        </form>
      </Panel>
    </div>
  );
}

function ReportResult({ content, canDispatch, canSave, onReset }: { content: string; canDispatch: boolean; canSave: boolean; onReset: () => void }) {
  const { user } = useAuth();
  const branding = useBranding().data ?? DEFAULT_BRANDING;
  const queryClient = useQueryClient();
  const [title, setTitle] = useState(defaultTitle);
  const [department, setDepartment] = useState("");
  const cleanContent = stripReportEmojis(content);
  const cleanTitle = stripReportEmojis(title.trim());
  const reportDepartment = department || branding.department_names.analysis_administration;
  const save = useMutation({
    mutationFn: () => api.post("/reporting/save-report", { title: cleanTitle, author: user?.full_name || user?.username || "Unknown", content: cleanContent }),
    onSuccess: () => {
      toast({ tone: "success", title: "Saved to the Shared Library" });
      queryClient.invalidateQueries({ queryKey: ["saved-reports"] });
    },
    onError: error => toast({ tone: "danger", title: "Report not saved", message: getApiErrorMessage(error, "The report could not be saved.") }),
  });

  return (
    <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 xl:grid-cols-[minmax(0,1.4fr)_minmax(340px,.6fr)]">
      <Panel title="Generated report" description="Kept for this browser session until you start a new report."
        action={<div className="flex flex-wrap gap-2">
          <Button size="sm" icon={FileDown} disabled={!cleanContent.trim()}
            onClick={() => printReport(`${branding.application_name} · ${cleanTitle || "Custom report"}`)}>Export PDF</Button>
          <Button size="sm" variant="ghost" icon={RotateCcw} onClick={onReset}>New report</Button>
        </div>}>
        <div className="mb-4 grid gap-3 md:grid-cols-2">
          <Field label="Report title">
            <Input value={title} onChange={event => { setTitle(stripReportEmojis(event.target.value)); save.reset(); }} maxLength={200} required />
          </Field>
          <Field label="Report department">
            <Select value={department} onChange={event => setDepartment(event.target.value)}>
              <option value="">{reportDepartment}</option>
              {BRANDING_DEPARTMENTS.map(item => (
                <option key={item.key} value={branding.department_names[item.key]}>{branding.department_names[item.key]}</option>
              ))}
            </Select>
          </Field>
        </div>
        {cleanContent ? <ReportBody content={cleanContent} /> : <EmptyState icon={FilePlus2} title="The generated report is empty" />}
        {cleanContent && <ReportPrintDocument title={cleanTitle || "Custom report"} department={reportDepartment} content={cleanContent} />}
      </Panel>

      {canDispatch || canSave
        ? (
          <div className="grid gap-5">
            {canSave && <Panel title="Save to library">
              <form className="grid gap-3" onSubmit={event => { event.preventDefault(); if (title.trim() && !save.isSuccess) save.mutate(); }}>
                <Button type="submit" variant="primary" icon={Save} loading={save.isPending} disabled={!title.trim() || save.isSuccess}>{save.isSuccess ? "Saved" : "Save"}</Button>
              </form>
            </Panel>}
            {canDispatch && <Panel title="Email">
              <EmailForm endpoint="/reporting/broadcast-custom" label="Custom report" payload={{ title: cleanTitle || "NOC Custom Intel Report", content: cleanContent }} />
            </Panel>}
          </div>
        )
        : <Notice tone="info">Saving reports needs Manage Report Library; emailing them needs Dispatch Exec Report.</Notice>}
    </div>
  );
}
