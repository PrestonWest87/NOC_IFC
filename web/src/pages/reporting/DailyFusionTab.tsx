import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CalendarDays, Clock, Sparkles } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton } from "../../components/ui/Data";
import api, { getApiErrorMessage } from "../../utils/api";
import { cx } from "../../utils/cx";
import { formatInChicago } from "../../utils/timezone";
import { toast } from "../../utils/toast";
import { EmailForm, ReportBody, type StatusReply } from "./shared";
import { AI_OFF, useIntegrations } from "../../hooks/useSystemStatus";
import { AiOffState } from "../../components/AiOffState";

/** One `/reporting/daily-briefings` row, newest report date first. */
type Briefing = { id: number; report_date: string | null; content: string | null; created_at: string | null };

const KEY = ["daily-briefings"];

/**
 * `report_date` is a Central calendar date serialized as local midnight (`2026-12-04T00:00:00`). Read the date part
 * as-is: converting it from UTC would show the previous day.
 */
const reportDay = (briefing: Briefing) => briefing.report_date?.slice(0, 10) ?? "";
const dayLabel = (day: string, options: Intl.DateTimeFormatOptions) => day ? new Date(`${day}T12:00:00`).toLocaleDateString("en-US", options) : "Undated";

/** Daily Master Fusion reports: the archive by date, the selected report, and its email broadcast. */
export function DailyFusionTab({ canGenerate, canDispatch }: { canGenerate: boolean; canDispatch: boolean }) {
  const { ai } = useIntegrations();
  const queryClient = useQueryClient();
  const briefings = useQuery({
    queryKey: KEY,
    queryFn: () => api.get<Briefing[]>("/reporting/daily-briefings").then(r => r.data),
    refetchInterval: 60000,
  });
  const list = briefings.data ?? [];
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const selected = list.find(briefing => briefing.id === selectedId) ?? list[0];

  // The server answers 200 with `status: "error"` when AI is disabled or generation fails.
  const generate = useMutation({
    mutationFn: () => api.post<StatusReply & { date?: string }>("/reporting/generate-daily").then(r => r.data),
    onSuccess: data => {
      if (data.status !== "ok") {
        toast({ tone: "danger", title: "Report not generated", message: data.message || "Report generation failed or AI is disabled." });
        return;
      }
      toast({ tone: "success", title: "Daily Fusion report generated", message: data.date });
      setSelectedId(null);
      queryClient.invalidateQueries({ queryKey: KEY });
    },
    onError: error => toast({ tone: "danger", title: "Report not generated", message: getApiErrorMessage(error, "The report could not be generated.") }),
  });

  const generateButton = canGenerate && (
    <Button size="sm" variant="primary" icon={Sparkles} loading={generate.isPending} disabled={!ai} title={ai ? undefined : AI_OFF} onClick={() => generate.mutate()}>
      {generate.isPending ? "Generating…" : "Generate yesterday's"}
    </Button>
  );

  if (briefings.isLoading) return <Skeleton className="h-96" />;
  if (briefings.isError) return <Notice tone="danger">{getApiErrorMessage(briefings.error, "Daily Fusion reports could not be loaded.")}</Notice>;
  if (!selected) {
    return (
      <Panel>
        {!ai ? <AiOffState /> : <EmptyState icon={CalendarDays} title="No Daily Fusion reports yet"
          description={canGenerate ? "Generate yesterday's report to start the archive. Reports are also generated on the scheduler." : "Reports appear here once the scheduler generates them."}
          action={generateButton} />}
      </Panel>
    );
  }

  const day = reportDay(selected);
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 lg:grid-cols-[240px_minmax(0,1fr)]">
      <Panel flush title="Archive" description={`${list.length} ${list.length === 1 ? "report" : "reports"}`}>
        <nav aria-label="Daily Fusion reports" className="max-h-[70vh] overflow-y-auto py-1">
          {list.map(briefing => {
            const current = briefing.id === selected.id;
            const briefingDay = reportDay(briefing);
            return (
              <button key={briefing.id} type="button" aria-current={current || undefined} onClick={() => setSelectedId(briefing.id)}
                className={cx("flex w-full items-baseline justify-between gap-3 border-l-2 px-5 py-2 text-left text-xs transition-colors",
                  current ? "border-accent-cyan bg-surface-raised/60 font-semibold text-fg" : "border-transparent text-fg-secondary hover:bg-surface-raised/40 hover:text-fg")}>
                <span>{dayLabel(briefingDay, { month: "short", day: "numeric", year: "numeric" })}</span>
                <span className="text-[11px] font-normal text-fg-muted">{dayLabel(briefingDay, { weekday: "short" })}</span>
              </button>
            );
          })}
        </nav>
      </Panel>

      <div className="grid gap-5">
        <Panel
          title={<><span className="mb-1.5 block text-[10px] font-semibold tracking-[.14em] text-accent-cyan uppercase">Daily Master Fusion Report</span>{dayLabel(day, { weekday: "long", month: "long", day: "numeric", year: "numeric" })}</>}
          description="Cyber, vulnerabilities, physical hazards, and cloud infrastructure for the Central calendar day."
          action={generateButton}>
          <p className="mb-3 inline-flex items-center gap-1.5 text-[11px] text-fg-muted">
            <Clock className="size-3.5" aria-hidden />Generated {formatInChicago(selected.created_at, undefined, "at an unknown time")}
          </p>
          {selected.content ? <ReportBody content={selected.content} /> : <EmptyState title="This report is empty" />}
        </Panel>

        {canDispatch && selected.content && (
          <Panel title="Broadcast" description="Email this report; Markdown is converted to HTML.">
            <EmailForm key={selected.id} endpoint="/reporting/broadcast" label="Daily Fusion report" payload={{ report_date: day, content: selected.content }} />
          </Panel>
        )}
      </div>
    </div>
  );
}
