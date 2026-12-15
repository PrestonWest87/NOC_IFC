import { useState } from "react";
import { CheckCircle2, ChevronDown, ChevronUp, FileText, Send, Settings2, ShieldAlert, Wrench } from "lucide-react";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { ConfirmButton } from "../../components/ui/ConfirmButton";
import { Checkbox, Textarea } from "../../components/ui/Form";
import type { Tone } from "../../components/ui/tones";
import api, { getApiErrorMessage } from "../../utils/api";
import { formatEtrDate, formatTimeInChicago } from "../../utils/timezone";
import { toast } from "../../utils/toast";
import { SITE_STATUS } from "./siteMap";
import { priorityTier, type RcaData, type Site } from "./useRcaData";
import { EMAIL_OFF, useIntegrations } from "../../hooks/useSystemStatus";

const PRIORITY_TONE: Record<number, Tone> = { 1: "danger", 2: "alert", 3: "warning", 4: "info", 5: "neutral" };

/**
 * One incident on the board: priority, root cause, patient zero, who acknowledged or dispatched it, maintenance,
 * and the operator actions the role allows. The ticket draft comes from `/rca/generate-ticket`, the same text
 * generator automatic tickets use, and is editable before it is sent.
 */
export function IncidentCard({ name, site, data, permissions, canAnalyze, onManage }: {
  name: string; site: Site | undefined; data: RcaData; canAnalyze: boolean; onManage: () => void;
  permissions: { dispatch: boolean; acknowledge: boolean; maintain: boolean };
}) {
  const { email } = useIntegrations();
  const [ticket, setTicket] = useState<string | null>(null);
  const [ticketOpen, setTicketOpen] = useState(false);
  const [drafting, setDrafting] = useState(false);
  const [sending, setSending] = useState(false);
  const rc = data.rootCause(name);
  const alerts = data.siteAlerts(name);
  const ids = alerts.map(alert => alert.id);
  const dispatched = alerts.length > 0 && alerts.every(alert => alert.is_dispatched);
  const acknowledged = alerts.find(alert => alert.acknowledged_by);
  const dispatchedBy = alerts.find(alert => alert.dispatched_by);
  const tier = priorityTier(rc?.priority);

  const draft = async () => {
    setDrafting(true);
    try {
      const cluster = data.cluster(name) ?? { alerts };
      const response = await api.post<{ ticket: string }>("/rca/generate-ticket", { site: name, priority: rc?.priority ?? "P3 - MODERATE", root_cause: rc?.cause ?? "Under Investigation", cluster });
      setTicket(response.data.ticket);
    } catch (error) {
      toast({ tone: "danger", title: "Ticket draft failed", message: getApiErrorMessage(error) });
    } finally {
      setDrafting(false);
    }
  };
  const toggleTicket = () => {
    setTicketOpen(open => !open);
    if (ticket === null && !drafting) void draft();
  };
  const send = async () => {
    setSending(true);
    try {
      const response = await api.post<{ status: string; message?: string }>("/rca/send-ticket", { site: name, priority: rc?.priority ?? "P3", ticket_text: ticket ?? "", alert_ids: ids });
      if (response.data.status !== "ok") throw new Error(response.data.message || "Ticket delivery failed.");
      data.markDispatched(ids, true);
      setTicketOpen(false);
      toast({ tone: "success", title: `Ticket sent for ${name}`, message: response.data.message });
    } catch (error) {
      toast({ tone: "danger", title: "Ticket not sent", message: getApiErrorMessage(error) });
    } finally {
      setSending(false);
    }
  };
  const fail = (title: string) => (error: unknown) => toast({ tone: "danger", title, message: getApiErrorMessage(error) });

  return (
    <article className="border border-line bg-card">
      <header className="flex flex-wrap items-center gap-2 border-b border-line px-5 py-3">
        <Badge tone={PRIORITY_TONE[tier] ?? "warning"}>{rc?.priority ?? "P3 - moderate"}</Badge>
        <h3 className="min-w-0 truncate text-sm font-semibold text-fg">{name}</h3>
        {site && <Badge tone={SITE_STATUS[site.status].tone}>{SITE_STATUS[site.status].label}</Badge>}
        {site?.under_maintenance && <Badge tone="info">Maintenance</Badge>}
        <span className="ml-auto text-[11px] text-fg-muted tabular-nums">{alerts.length} alert{alerts.length === 1 ? "" : "s"}</span>
      </header>

      <div className="grid gap-3 px-5 py-4">
        <p className="border-l-2 border-accent-orange bg-surface-raised/50 px-3 py-2 text-[13px] leading-5 text-fg">
          {rc?.cause ?? (canAnalyze ? "Awaiting analysis…" : "Root-cause analysis needs Action: Run RCA Analysis.")}
        </p>
        <dl className="grid gap-x-6 gap-y-1.5 text-xs sm:grid-cols-2">
          <div className="flex items-center gap-2">
            <dt className="flex items-center gap-1.5 text-fg-muted"><ShieldAlert className="size-3.5" aria-hidden />Patient zero</dt>
            <dd className={rc?.patientZero ? "font-semibold text-accent-red" : "text-fg-secondary"}>{rc?.patientZero ?? "Indeterminate (simultaneous failure)"}</dd>
          </div>
          {rc?.blastRadius && rc.blastRadius !== "Unknown" && (
            <div className="flex items-center gap-2"><dt className="text-fg-muted">Blast radius</dt><dd className="text-fg-secondary">{rc.blastRadius}</dd></div>
          )}
          {acknowledged && (
            <div className="flex items-center gap-2 sm:col-span-2">
              <dt className="flex items-center gap-1.5 text-fg-muted"><CheckCircle2 className="size-3.5 text-accent-green" aria-hidden />Acknowledged</dt>
              <dd className="text-fg-secondary">{acknowledged.acknowledged_by}{acknowledged.acknowledged_at && ` · ${formatTimeInChicago(acknowledged.acknowledged_at)}`}</dd>
            </div>
          )}
          {dispatchedBy && (
            <div className="flex items-center gap-2 sm:col-span-2">
              <dt className="flex items-center gap-1.5 text-fg-muted"><Send className="size-3.5" aria-hidden />Dispatched</dt>
              <dd className="text-fg-secondary">{dispatchedBy.dispatched_by}{dispatchedBy.dispatched_at && ` · ${formatTimeInChicago(dispatchedBy.dispatched_at)}`}</dd>
            </div>
          )}
        </dl>

        {site?.under_maintenance && (
          <div className="flex gap-2.5 border-l-2 border-accent-blue bg-accent-blue/10 px-3 py-2 text-xs">
            <Wrench className="mt-0.5 size-3.5 shrink-0 text-accent-blue" aria-hidden />
            <div className="min-w-0">
              <p className="font-semibold text-fg">Under maintenance · ETR {site.maintenance_etr ? formatEtrDate(site.maintenance_etr) : "unknown"}</p>
              <p className="text-fg-secondary">{site.maintenance_reason || "No reason provided."}</p>
              {site.status_modified_by && <p className="mt-0.5 text-[11px] text-fg-muted">Last changed by {site.status_modified_by}{site.status_modified_at && ` · ${formatTimeInChicago(site.status_modified_at)}`}</p>}
            </div>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2 pt-1">
          {permissions.dispatch && (
            <Checkbox label="Ticket dispatched" checked={dispatched} disabled={ids.length === 0 || data.dispatch.isPending} className="mr-2 text-xs"
              onChange={checked => data.dispatch.mutate({ ids, dispatched: checked }, { onError: fail("Dispatch status not saved") })} />
          )}
          {permissions.dispatch && (
            <Button size="sm" icon={FileText} onClick={toggleTicket} aria-expanded={ticketOpen}>
              {ticketOpen ? "Hide ticket" : "Draft ticket"}{ticketOpen ? <ChevronUp className="size-3.5" aria-hidden /> : <ChevronDown className="size-3.5" aria-hidden />}
            </Button>
          )}
          {(permissions.dispatch || permissions.maintain || permissions.acknowledge) && site && (
            <Button size="sm" variant="ghost" icon={Settings2} onClick={onManage}>Manage site</Button>
          )}
          {permissions.acknowledge && (
            <ConfirmButton size="sm" variant="secondary" icon={CheckCircle2} className="ml-auto" disabled={ids.length === 0} loading={data.acknowledge.isPending}
              confirmTitle={`Acknowledge ${name}?`} confirmLabel="Acknowledge"
              confirmDescription={`Acknowledges the ${ids.length} alert${ids.length === 1 ? "" : "s"} in this incident and clears it from the board.`}
              onConfirm={() => data.acknowledge.mutate(ids, {
                onSuccess: () => toast({ tone: "success", title: `${name} acknowledged` }),
                onError: fail("Acknowledge failed"),
              })}>
              Acknowledge
            </ConfirmButton>
          )}
        </div>

        {permissions.dispatch && ticketOpen && (
          <div className="grid gap-2 border-t border-line pt-3">
            <label htmlFor={`ticket-${name}`} className="text-[11px] font-semibold text-fg-secondary">Ticket notes / RCA summary</label>
            <Textarea id={`ticket-${name}`} rows={10} className="font-mono text-xs" value={ticket ?? ""} placeholder={drafting ? "Drafting ticket…" : ""}
              disabled={drafting} onChange={event => setTicket(event.target.value)} />
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-[11px] text-fg-muted">Sent to the configured Remedyforce ticket address and marks these alerts dispatched.</p>
              <Button variant="primary" size="sm" icon={Send} loading={sending} disabled={drafting || !ticket?.trim() || ids.length === 0 || !email} title={email ? undefined : EMAIL_OFF} onClick={send}>Send ticket</Button>
            </div>
          </div>
        )}
      </div>
    </article>
  );
}
