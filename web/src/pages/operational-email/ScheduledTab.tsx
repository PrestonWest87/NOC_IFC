import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CalendarClock, RefreshCw, X } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { ConfirmButton } from "../../components/ui/ConfirmButton";
import { Badge, Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton, Table, Td, Th } from "../../components/ui/Data";
import type { Tone } from "../../components/ui/tones";
import api, { getApiErrorMessage } from "../../utils/api";
import { formatInChicago } from "../../utils/timezone";
import { toast } from "../../utils/toast";
import { SCHEDULED_KEY, WEEKDAYS, templateLabel, useTemplates, type ScheduledEmail } from "./email";

const STATUS_TONE: Record<string, Tone> = { scheduled: "info", active: "info", processing: "warning", sending: "warning", failed: "danger", error: "danger" };

const cadence = (item: ScheduledEmail) => item.schedule_type === "once" ? "One-time"
  : item.schedule_type === "daily" ? `Daily at ${item.recurrence_time} CT`
    : `${WEEKDAYS[item.recurrence_weekday ?? 0]}s at ${item.recurrence_time} CT`;

/** Active one-time and recurring schedules, with cancellation (not while a send is processing). */
export function ScheduledTab({ canCancel }: { canCancel: boolean }) {
  const queryClient = useQueryClient();
  const templates = useTemplates();
  const scheduled = useQuery({
    queryKey: SCHEDULED_KEY,
    queryFn: () => api.get<ScheduledEmail[]>("/operational-email/scheduled").then(response => response.data),
    refetchInterval: 30000,
  });
  const cancel = useMutation({
    mutationFn: (id: number) => api.delete(`/operational-email/scheduled/${id}`),
    onSuccess: () => {
      toast({ tone: "success", title: "Schedule cancelled" });
      queryClient.invalidateQueries({ queryKey: SCHEDULED_KEY });
    },
    onError: error => toast({ tone: "danger", title: "Schedule not cancelled", message: getApiErrorMessage(error, "The schedule could not be cancelled.") }),
  });
  const list = scheduled.data ?? [];

  return (
    <Panel flush title="Scheduled emails" description="Times are Central. Each company of a grouped send is scheduled separately."
      action={<Button size="sm" variant="ghost" icon={RefreshCw} loading={scheduled.isFetching} onClick={() => scheduled.refetch()}>Refresh</Button>}>
      {scheduled.isLoading ? <div className="p-5"><Skeleton className="h-48" /></div>
        : scheduled.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(scheduled.error, "Schedules could not be loaded.")}</Notice></div>
        : list.length === 0 ? <EmptyState icon={CalendarClock} title="No active schedules" description="Choose Schedule under Delivery when composing an email." />
        : (
          <Table minWidth={860}>
            <thead><tr><Th>Email</Th><Th>To</Th><Th>Repeats</Th><Th>Next send</Th><Th>Status</Th><Th><span className="sr-only">Actions</span></Th></tr></thead>
            <tbody>
              {list.map(item => (
                <tr key={item.id}>
                  <Td className="max-w-[340px]">
                    <p className="truncate font-semibold text-fg">{item.subject}</p>
                    <p className="mt-0.5 text-[11px] text-fg-muted">
                      {templateLabel(templates.data?.templates, item.template_key)}{item.group_company ? ` · ${item.group_company}` : ""}{item.bcc_copy_only ? " · Bcc copy, circuit details filtered" : ""}
                    </p>
                  </Td>
                  <Td className="max-w-[240px] truncate">{item.to.join(", ") || (item.bcc_copy_only ? "Bcc only" : "—")}</Td>
                  <Td className="whitespace-nowrap">{cadence(item)}</Td>
                  <Td className="whitespace-nowrap tabular-nums">{formatInChicago(item.next_run_at, undefined, "—")}</Td>
                  <Td>
                    <Badge tone={STATUS_TONE[item.status] ?? "neutral"}>{item.status}</Badge>
                    {item.last_error && <p className="mt-1 max-w-[220px] text-[11px] text-accent-red">{item.last_error}</p>}
                  </Td>
                  <Td className="text-right">
                    {canCancel && item.status !== "processing" && (
                      <ConfirmButton size="sm" icon={X} loading={cancel.isPending && cancel.variables === item.id} confirmTitle="Cancel this schedule?" confirmLabel="Cancel schedule"
                        confirmDescription={`"${item.subject}" will not be sent again.`} onConfirm={() => cancel.mutate(item.id)}>
                        Cancel
                      </ConfirmButton>
                    )}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
    </Panel>
  );
}
