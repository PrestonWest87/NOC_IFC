import { useState, type FormEvent } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { BookOpen, Plus, Sparkles, Zap } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Notice } from "../../components/ui/Badge";
import { EmptyState, SegmentedControl, Skeleton, Stat } from "../../components/ui/Data";
import { Field, Input, Select, Textarea } from "../../components/ui/Form";
import { MarkdownContent } from "../../components/MarkdownContent";
import api, { getApiErrorMessage } from "../../utils/api";
import { useAuth } from "../../utils/AuthContext";
import { hasActionPermission } from "../../utils/permissions";
import { chicagoDateString, ensureUtcDate, formatTimeInChicago } from "../../utils/timezone";
import { toast } from "../../utils/toast";
import type { Analysis } from "../aiops-rca/useRcaData";
import { EntryDialog, EntryList } from "./EntryList";
import { MAX_CONTENT, SHIFTS, useLogEntries, useLogRoles, type ShiftLogEntry } from "./logbook";

const SCOPES = [{ id: "shift", label: "Shift" }, { id: "fullday", label: "End of day" }, { id: "week", label: "Week" }] as const;
type Scope = typeof SCOPES[number]["id"];
const SCOPE_LABEL: Record<Scope, (shift: string) => string> = {
  shift: shift => `${shift} Shift Handoff`,
  fullday: () => "End-of-Day Operational Handoff",
  week: () => "End-of-Week Operational Handoff",
};

/** `2h 05m` / `14m` since an alert time. */
function since(value: string): string {
  const minutes = Math.max(0, Math.floor((Date.now() - ensureUtcDate(value).getTime()) / 60000));
  return minutes >= 60 ? `${Math.floor(minutes / 60)}h ${String(minutes % 60).padStart(2, "0")}m` : `${minutes}m`;
}

/** One line per correlated AIOps site: priority, origin node, time down, and the likely cause. */
function draftFromAnalysis(analysis: Analysis): string {
  const lines = Object.entries(analysis.clustered ?? {}).map(([site, cluster]) => {
    const [cause, , priority] = analysis.root_cause?.[site] ?? [];
    const origin = cluster.patient_zero;
    const parts = [priority, origin?.node_name && `origin ${origin.node_name}`, origin?.received_at && `down ${since(origin.received_at)}`].filter(Boolean);
    return `AIOps: ${site}${parts.length ? ` (${parts.join(", ")})` : ""}${cause ? `. Likely cause: ${cause}` : ""}.`;
  });
  return lines.length ? lines.join("\n") : "No active AIOps infrastructure incidents.";
}

/** Today's running log: the entry composer, today's timeline, and the handoff report generator. */
export function ActiveShiftTab({ canSubmit, canDraft, canGenerate }: { canSubmit: boolean; canDraft: boolean; canGenerate: boolean }) {
  const { user } = useAuth();
  const canAllRoles = hasActionPermission(user, "logbook.roles.all");
  const today = chicagoDateString();
  const entries = useLogEntries("All", today, today);
  const list = entries.data ?? [];
  const [selected, setSelected] = useState<ShiftLogEntry | null>(null);

  const analysts = new Set(list.map(entry => entry.analyst)).size;

  return (
    <div className="grid gap-5">
      <section aria-label="Today" className="flex flex-wrap gap-x-8 gap-y-3 border-b border-line pb-4 sm:gap-0 sm:divide-x sm:divide-line">
        <Stat className="sm:pr-5" label="Entries today" value={entries.isLoading ? "—" : list.length} />
        <Stat className="sm:px-5" label="Analysts" value={entries.isLoading ? "—" : analysts} />
        <Stat className="sm:px-5" label="Last entry" value={list[0] ? formatTimeInChicago(list[0].created_at) : "—"} hint={list[0]?.analyst ?? undefined} />
      </section>

      <div className={`grid grid-cols-[minmax(0,1fr)] items-start gap-5 ${canGenerate ? "xl:grid-cols-[minmax(0,1.35fr)_minmax(360px,.65fr)]" : ""}`}>
        <div className="grid gap-5">
          {canSubmit
            ? <Composer canAllRoles={canAllRoles} canDraft={canDraft} />
            : <Notice tone="info">Your current access lets you read the logbook but not add entries.</Notice>}

          <Panel flush title="Today's log" description="Newest first · select an entry to read it in full"
            action={<span className="text-fg-muted">{new Date(`${today}T12:00:00`).toLocaleDateString("en-US", { weekday: "long", month: "long", day: "numeric" })}</span>}>
            {entries.isLoading ? <div className="p-5"><Skeleton className="h-40" /></div>
              : entries.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(entries.error, "The log could not be loaded.")}</Notice></div>
              : list.length === 0 ? <EmptyState icon={BookOpen} title="Nothing logged today" description={canSubmit ? "Entries you and your team add appear here." : undefined} />
              : <EntryList entries={list} onSelect={setSelected} />}
          </Panel>
        </div>

        {canGenerate && <HandoffPanel canAllRoles={canAllRoles} />}
      </div>

      <EntryDialog entry={selected} onClose={() => setSelected(null)} />
    </div>
  );
}

function Composer({ canAllRoles, canDraft }: { canAllRoles: boolean; canDraft: boolean }) {
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const roles = useLogRoles();
  const [shift, setShift] = useState(() => [...SHIFTS, "No Shift"].includes(user?.default_shift ?? "") ? user!.default_shift! : "No Shift");
  const [date, setDate] = useState(chicagoDateString);
  const [role, setRole] = useState(user?.roles?.[0] ?? "");
  const [content, setContent] = useState("");

  const append = (text: string) => setContent(current => (current.trim() ? `${current.trimEnd()}\n\n` : "") + text);

  const draft = useMutation({
    mutationFn: () => api.post<Analysis>("/rca/analyze").then(r => r.data),
    onSuccess: analysis => append(draftFromAnalysis(analysis)),
    onError: error => toast({ tone: "danger", title: "AIOps draft failed", message: getApiErrorMessage(error, "Active incidents could not be analyzed.") }),
  });

  const save = useMutation({
    mutationFn: () => api.post("/logbook/entries", null, {
      params: { role, shift_period: shift, content: content.trim(), custom_date: shift === "No Shift" ? date : undefined },
    }),
    onSuccess: () => {
      setContent("");
      toast({ tone: "success", title: "Added to the log" });
      queryClient.invalidateQueries({ queryKey: ["logbook"] });
    },
    onError: error => toast({ tone: "danger", title: "Entry not saved", message: getApiErrorMessage(error, "The entry could not be saved.") }),
  });

  const submit = (event?: FormEvent) => {
    event?.preventDefault();
    if (content.trim() && !save.isPending) save.mutate();
  };

  return (
    <Panel title="New entry" description="Incident updates, dispatches, and notes for the next shift"
      action={canDraft && <Button size="sm" variant="ghost" icon={Zap} loading={draft.isPending} onClick={() => draft.mutate()}>Draft from AIOps</Button>}>
      <form onSubmit={submit} className="grid gap-3">
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="Shift">
            <Select value={shift} onChange={e => setShift(e.target.value)}>
              {SHIFTS.map(option => <option key={option}>{option}</option>)}
              <option value="No Shift">No shift (pick a date)</option>
            </Select>
          </Field>
          {shift === "No Shift" && (
            <Field label="Date">
              <Input type="date" value={date} max={chicagoDateString()} onChange={e => setDate(e.target.value)} required />
            </Field>
          )}
          {(canAllRoles || (user?.roles?.length ?? 0) > 1) && (
            <Field label="Log as role">
              <Select value={role} onChange={e => setRole(e.target.value)}>
                {((canAllRoles ? roles.data : user?.roles) ?? [role]).map(option => <option key={option}>{option}</option>)}
              </Select>
            </Field>
          )}
        </div>
        <Field label="Notes">
          <Textarea value={content} onChange={e => setContent(e.target.value)} rows={6} maxLength={MAX_CONTENT}
            placeholder="Circuit flap on MAIN-1, dispatched ticket #12345…"
            onKeyDown={e => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) submit(); }} />
        </Field>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <span className="text-[11px] text-fg-muted">Ctrl+Enter to add{content.length > MAX_CONTENT * 0.9 && ` · ${content.length.toLocaleString()} / ${MAX_CONTENT.toLocaleString()}`}</span>
          <Button type="submit" variant="primary" icon={Plus} loading={save.isPending} disabled={!content.trim()}>Add to log</Button>
        </div>
      </form>
    </Panel>
  );
}

type SummaryResponse = { status: string; summary?: string; message?: string; used_fallback?: boolean };

function HandoffPanel({ canAllRoles }: { canAllRoles: boolean }) {
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const roles = useLogRoles();
  const [scope, setScope] = useState<Scope>("shift");
  const [shift, setShift] = useState<string>("Morning");
  const [role, setRole] = useState("All");

  const generate = useMutation({
    mutationFn: () => api.post<SummaryResponse>("/logbook/generate-summary", {
      // End of day covers the caller's own role; the server pins users without View All Shift Log Roles to one of their roles regardless.
      role_filter: scope === "fullday" ? user?.roles?.[0] ?? "" : role,
      shift_period: shift,
      timeframe: scope,
      timeframe_label: SCOPE_LABEL[scope](shift),
      auto_append: true,
    }).then(r => r.data),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["logbook"] }),
    onError: error => toast({ tone: "danger", title: "Report not generated", message: getApiErrorMessage(error, "The handoff report could not be generated.") }),
  });
  const result = generate.data;

  return (
    <Panel title="Handoff report" description="Summarizes the log and adds the report to it as an entry">
      <div className="grid gap-3">
        <SegmentedControl label="Report scope" options={SCOPES} value={scope} onChange={setScope} />
        {(scope === "shift" || (canAllRoles && scope === "week")) && (
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-1 2xl:grid-cols-2">
            {scope === "shift" && (
              <Field label="Shift">
                <Select value={shift} onChange={e => setShift(e.target.value)}>
                  {SHIFTS.map(option => <option key={option}>{option}</option>)}
                </Select>
              </Field>
            )}
            {canAllRoles && (
              <Field label="Roles">
                <Select value={role} onChange={e => setRole(e.target.value)}>
                  <option value="All">All roles</option>
                  {(roles.data ?? []).map(option => <option key={option}>{option}</option>)}
                </Select>
              </Field>
            )}
          </div>
        )}
        <p className="text-[11px] text-fg-muted">
          {scope === "shift" ? `Today's ${shift.toLowerCase()} entries.` : scope === "fullday" ? "All of today's entries, without earlier reports." : "The last seven days, without earlier reports."}
          {" "}AI generation can take up to 5 minutes for large summaries.
        </p>
        <Button variant="primary" icon={Sparkles} loading={generate.isPending} onClick={() => generate.mutate()}>
          {generate.isPending ? "Generating…" : "Generate and add to log"}
        </Button>
      </div>

      {result?.summary && (
        <div className="mt-4 grid gap-3 border-t border-line pt-4" aria-live="polite">
          {result.used_fallback && <Notice tone="warning">{result.message || "AI was unavailable; a source-only summary was generated."}</Notice>}
          <div className="max-h-[560px] overflow-y-auto text-xs leading-5 text-fg-secondary [&_h2]:text-fg [&_h3]:text-fg [&_h4]:text-fg [&_strong]:text-fg">
            <MarkdownContent content={result.summary} />
          </div>
        </div>
      )}
    </Panel>
  );
}
