import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ClipboardList, Mail, Plus, Trash2 } from "lucide-react";
import { Badge, Notice } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { ConfirmButton } from "../../components/ui/ConfirmButton";
import { EmptyState, Skeleton, Table, Td, Th } from "../../components/ui/Data";
import { Dialog } from "../../components/ui/Dialog";
import { Field, Input, Select, Textarea } from "../../components/ui/Form";
import { Panel } from "../../components/ui/PageShell";
import api, { getApiErrorMessage } from "../../utils/api";
import { chicagoDateString, formatInChicago } from "../../utils/timezone";
import { toast } from "../../utils/toast";
import { MOP_LEVEL_TONE, MOP_LEVELS, MOPS_QUERY, mopDate, type IntrusiveMop, type MopLevel, type MopSuggestion } from "./infrastructure";

const SUGGESTIONS_KEY = ["infrastructure-mop-suggestions"];

type Draft = { work_orders: string; summary: string; level: MopLevel; date: string; description: string; source_email_id?: number };

const EMPTY: Draft = { work_orders: "", summary: "", level: "Medium", date: "", description: "" };

const draftFrom = (suggestion: MopSuggestion): Draft => ({
  work_orders: suggestion.work_orders, summary: suggestion.summary, level: suggestion.level ?? "Medium",
  date: suggestion.date ?? "", description: suggestion.description, source_email_id: suggestion.email_id,
});

/** Form dialog for one Intrusive MOP, blank or drafted from a suggestion; the server validates every field again. */
function AddMopDialog({ initial, onClose }: { initial: Draft | null; onClose: () => void }) {
  const queryClient = useQueryClient();
  const [form, setForm] = useState(initial ?? EMPTY);
  const set = (key: keyof Draft) => (event: { target: { value: string } }) => setForm(current => ({ ...current, [key]: event.target.value }));
  const add = useMutation({
    mutationFn: () => api.post<IntrusiveMop>("/dashboard/infrastructure-mops", { ...form, date: form.date || chicagoDateString() }).then(r => r.data),
    onSuccess: mop => {
      toast({ tone: "success", title: "MOP added", message: `${mop.work_orders} on ${mopDate(mop.date)}.` });
      void queryClient.invalidateQueries({ queryKey: MOPS_QUERY.queryKey });
      void queryClient.invalidateQueries({ queryKey: SUGGESTIONS_KEY });
      onClose();
    },
  });
  const submit = (event: FormEvent) => { event.preventDefault(); add.mutate(); };

  return (
    <Dialog open={initial !== null} onClose={onClose} title="Add Intrusive MOP"
      description={form.source_email_id
        ? "Drafted from a Fiber Maintenance Notification. Review every field before adding."
        : "Intrusive MOPs are listed on this tab and summarized in the AI stability brief."}
      footer={<>
        <Button variant="ghost" onClick={onClose}>Cancel</Button>
        <Button variant="primary" type="submit" form="add-mop" loading={add.isPending}>Add MOP</Button>
      </>}>
      <form id="add-mop" onSubmit={submit} className="grid gap-4">
        {add.isError && <Notice tone="danger">{getApiErrorMessage(add.error)}</Notice>}
        <div className="grid gap-4 sm:grid-cols-[1fr_9rem_10rem]">
          <Field label="Work orders" required hint="Separate several with commas.">
            <Input value={form.work_orders} onChange={set("work_orders")} maxLength={500} required autoFocus />
          </Field>
          <Field label="Level" required>
            <Select value={form.level} onChange={set("level")}>
              {MOP_LEVELS.map(level => <option key={level} value={level}>{level}</option>)}
            </Select>
          </Field>
          <Field label="Date" required hint="Central">
            <Input type="date" value={form.date || chicagoDateString()} onChange={set("date")} required />
          </Field>
        </div>
        <Field label="Summary" required hint="What the work is, in one line.">
          <Input value={form.summary} onChange={set("summary")} maxLength={1000} required />
        </Field>
        <Field label="Description" required>
          <Textarea value={form.description} onChange={set("description")} maxLength={4000} required />
        </Field>
      </form>
    </Dialog>
  );
}

/** Fiber Maintenance Notifications not yet added as MOPs, each opening the add dialog pre-filled. */
function Suggestions({ onReview }: { onReview: (draft: Draft) => void }) {
  const suggestions = useQuery({
    queryKey: SUGGESTIONS_KEY,
    queryFn: () => api.get<{ suggestions: MopSuggestion[] }>("/dashboard/infrastructure-mops/suggestions").then(r => r.data.suggestions),
    refetchInterval: 300000,
  });
  if (suggestions.isError) return <Notice tone="warning" className="m-4">MOP suggestions could not be loaded: {getApiErrorMessage(suggestions.error)}</Notice>;
  if (!suggestions.data?.length) return null;
  return (
    <section aria-label="Suggested MOPs" className="border-b border-line bg-surface-raised/40 px-4 py-3">
      <h3 className="mb-2 flex items-center gap-1.5 text-[10px] font-semibold tracking-[.1em] text-fg-muted uppercase">
        <Mail className="size-3.5" aria-hidden />Suggested from Fiber Maintenance Notifications
      </h3>
      <ul className="grid gap-2">
        {suggestions.data.map(suggestion => (
          <li key={suggestion.email_id} className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
            <span className="w-32 shrink-0 tabular-nums text-fg-secondary">{suggestion.date ? mopDate(suggestion.date) : "Date not found"}</span>
            {suggestion.level ? <Badge tone={MOP_LEVEL_TONE[suggestion.level]}>{suggestion.level}</Badge> : <Badge tone="neutral">Level ?</Badge>}
            <span className="min-w-0 flex-1 text-fg">{suggestion.summary}</span>
            <span className="text-[11px] text-fg-muted">
              {suggestion.status === "scheduled" && suggestion.scheduled_at
                ? `Scheduled ${formatInChicago(suggestion.scheduled_at, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZone: "America/Chicago" })}`
                : suggestion.sent_at ? `Sent ${formatInChicago(suggestion.sent_at, { month: "short", day: "numeric", timeZone: "America/Chicago" })}` : "Sending"}
            </span>
            <Button size="sm" icon={Plus} onClick={() => onReview(draftFrom(suggestion))} aria-label={`Review and add MOP: ${suggestion.summary}`}>Review &amp; add</Button>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** The Intrusive MOPs, newest date first; operators with Manage Infrastructure Data add and delete them. */
export function MopsPanel({ canManage, canSuggest }: { canManage: boolean; canSuggest: boolean }) {
  const queryClient = useQueryClient();
  // The draft being added (blank for Add MOP); null when the dialog is closed. The key remounts the form for each draft.
  const [draft, setDraft] = useState<{ value: Draft; key: number } | null>(null);
  const open = (value: Draft) => setDraft({ value, key: Date.now() });
  const mops = useQuery(MOPS_QUERY);
  const remove = useMutation({
    mutationFn: (mop: IntrusiveMop) => api.delete(`/dashboard/infrastructure-mops/${mop.id}`),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: MOPS_QUERY.queryKey });
      void queryClient.invalidateQueries({ queryKey: SUGGESTIONS_KEY });
    },
    onError: error => toast({ tone: "danger", title: "MOP not deleted", message: getApiErrorMessage(error) }),
  });
  const data = mops.data;
  const count = (level: MopLevel) => data?.filter(mop => mop.level === level).length ?? 0;

  return (
    <Panel flush title="Intrusive MOPs"
      description={data?.length ? `${data.length} MOP${data.length === 1 ? "" : "s"}, newest date first` : "Intrusive Methods of Procedure, summarized in the AI brief"}
      action={<div className="flex flex-wrap items-center gap-1.5">
        {data && data.length > 0 && [...MOP_LEVELS].reverse().map(level => <Badge key={level} tone={MOP_LEVEL_TONE[level]}>{count(level)} {level}</Badge>)}
        {canManage && <Button size="sm" icon={Plus} onClick={() => open(EMPTY)}>Add MOP</Button>}
      </div>}>
      {canSuggest && <Suggestions onReview={open} />}
      {mops.isError ? <Notice tone="danger" className="m-4">Intrusive MOPs could not be loaded: {getApiErrorMessage(mops.error)}</Notice>
        : mops.isPending ? <Skeleton className="m-4 h-24" />
          : !data?.length ? <EmptyState icon={ClipboardList} title="No Intrusive MOPs" description={canManage ? "Add a MOP to list it here and include it in the brief." : "No MOPs have been added."} className="py-8" />
            : (
              <div className="max-h-[420px] overflow-y-auto">
                <Table minWidth={960}>
                  <thead><tr><Th>Date</Th><Th>Level</Th><Th>Work orders</Th><Th>Summary</Th><Th>Description</Th><Th className="whitespace-nowrap">Added by</Th>{canManage && <Th><span className="sr-only">Actions</span></Th>}</tr></thead>
                  <tbody>
                    {data.map(mop => (
                      <tr key={mop.id}>
                        <Td className="whitespace-nowrap tabular-nums">{mopDate(mop.date)}</Td>
                        <Td><Badge tone={MOP_LEVEL_TONE[mop.level]}>{mop.level}</Badge></Td>
                        <Td className="font-mono text-fg">{mop.work_orders}</Td>
                        <Td>{mop.summary}</Td>
                        <Td className="max-w-[28rem] whitespace-pre-line">{mop.description}</Td>
                        <Td className="whitespace-nowrap text-fg-muted">{mop.created_by}</Td>
                        {canManage && (
                          <Td className="text-right">
                            <ConfirmButton size="icon-sm" variant="ghost" icon={Trash2} aria-label={`Delete MOP ${mop.work_orders}`}
                              confirmTitle="Delete this MOP?" confirmDescription={`${mop.work_orders} on ${mopDate(mop.date)} will be removed from the tab and future briefs.`}
                              confirmLabel="Delete" onConfirm={() => remove.mutate(mop)} />
                          </Td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </Table>
              </div>
            )}
      {draft && <AddMopDialog key={draft.key} initial={draft.value} onClose={() => setDraft(null)} />}
    </Panel>
  );
}
