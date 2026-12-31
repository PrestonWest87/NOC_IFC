import { useState } from "react";
import { CheckCircle2, Wrench } from "lucide-react";
import { Dialog } from "../../components/ui/Dialog";
import { Button } from "../../components/ui/Button";
import { Field, Input, Textarea } from "../../components/ui/Form";
import { Notice, StatusDot } from "../../components/ui/Badge";
import { getApiErrorMessage } from "../../utils/api";
import { chicagoDateString, formatTimeInChicago } from "../../utils/timezone";
import { toast } from "../../utils/toast";
import { cx } from "../../utils/cx";
import { SITE_STATUS } from "./siteMap";
import type { RcaData, Site, SiteStatus } from "./useRcaData";

type Workflow = Exclude<SiteStatus, "up"> | "maintenance";
const WORKFLOWS: { id: Workflow; label: string; hint: string }[] = [
  { id: "actionRequired", label: "Down / action required", hint: "New issue, not yet worked" },
  { id: "investigating", label: "Investigating", hint: "An operator is looking at it" },
  { id: "needsDispatch", label: "Needs dispatch", hint: "Field work required, no ticket yet" },
  { id: "dispatched", label: "Ticket dispatched", hint: "A ticket is out for the alerts" },
  { id: "maintenance", label: "Under maintenance", hint: "Planned or ongoing work, with an ETR" },
];

/** The workflow a site is in now, used to preselect the dialog. */
function currentWorkflow(site: Site): Workflow | null {
  if (site.under_maintenance) return "maintenance";
  return site.status === "up" ? null : site.status;
}

/**
 * Manage one site: mark it up (resolving its alerts), set its workflow status, and set or clear maintenance.
 * Statuses other than maintenance need an active alert. Each choice is offered only with its grant:
 * `Action: Dispatch RCA Tickets` (workflow), `Action: Manage Site Maintenance`, `Action: Acknowledge RCA Alerts` (mark up).
 */
export function SiteDialog({ site, data, permissions, onClose }: {
  site: Site; data: RcaData; onClose: () => void;
  permissions: { dispatch: boolean; maintain: boolean; acknowledge: boolean };
}) {
  const [workflow, setWorkflow] = useState<Workflow | null>(() => currentWorkflow(site));
  const [etr, setEtr] = useState(() => site.maintenance_etr?.substring(0, 10) ?? chicagoDateString());
  const [reason, setReason] = useState(site.maintenance_reason ?? "");
  const [error, setError] = useState("");
  const hasAlerts = site.alert_count > 0;
  const options = WORKFLOWS.filter(option => option.id === "maintenance" ? permissions.maintain : permissions.dispatch);
  const saving = data.investigate.isPending || data.maintenance.isPending || data.dispatch.isPending || data.needsDispatch.isPending;

  const run = async (work: () => Promise<unknown>, done: string, fallback: string) => {
    setError("");
    try {
      await work();
      toast({ tone: "success", title: done });
      onClose();
    } catch (failure) {
      setError(getApiErrorMessage(failure, fallback));
    }
  };

  // One write at a time: each one refetches the board, and overlapping refetches could briefly show stale state.
  const save = () => run(async () => {
    const ids = data.alerts.filter(alert => alert.mapped_location === site.name).map(alert => alert.id);
    const isMaintenance = workflow === "maintenance";
    if (permissions.dispatch) await data.investigate.mutateAsync({ site: site.name, is_investigating: workflow === "investigating" });
    if (permissions.maintain) {
      await data.maintenance.mutateAsync({ site_name: site.name, is_maint: isMaintenance, etr: isMaintenance ? etr : "", reason: isMaintenance ? reason : "" });
    }
    // Needs dispatch and investigating clear the ticket flag; dispatched sets it; maintenance keeps the alerts' history.
    if (permissions.dispatch && ids.length > 0 && workflow && !isMaintenance) await data.dispatch.mutateAsync({ ids, dispatched: workflow === "dispatched" });
    if (permissions.dispatch && ids.length > 0 && workflow) await data.needsDispatch.mutateAsync({ site: site.name, needs: workflow === "needsDispatch" });
  }, `${site.name} updated`, "Site status could not be saved.");

  return (
    <Dialog open onClose={onClose} title={site.name} description={[site.loc_type, `${site.alert_count} unresolved alert${site.alert_count === 1 ? "" : "s"}`].filter(Boolean).join(" · ")}
      footer={<>
        {permissions.maintain && site.under_maintenance && (
          <Button variant="ghost" icon={Wrench} loading={data.maintenance.isPending} className="mr-auto"
            onClick={() => run(() => data.maintenance.mutateAsync({ site_name: site.name, is_maint: false, etr: "", reason: "" }), `Maintenance cleared for ${site.name}`, "Maintenance could not be cleared.")}>
            Clear maintenance
          </Button>
        )}
        <Button onClick={onClose}>Cancel</Button>
        {options.length > 0 && <Button variant="primary" loading={saving} disabled={data.resolveSite.isPending} onClick={save}>Save changes</Button>}
      </>}>
      <div className="grid gap-5">
        <section className="flex flex-wrap items-center justify-between gap-3 border-b border-line pb-4">
          <div>
            <p className="text-[10px] font-semibold tracking-[.1em] text-fg-muted uppercase">Operational health</p>
            <StatusDot tone={SITE_STATUS[site.status].tone} pulse={hasAlerts} className="mt-1 text-[13px] text-fg">{hasAlerts ? "Down · action required" : "Up · clear"}</StatusDot>
          </div>
          {permissions.acknowledge && hasAlerts && (
            <Button icon={CheckCircle2} loading={data.resolveSite.isPending} disabled={saving}
              onClick={() => run(() => data.resolveSite.mutateAsync(site.name), `${site.name} marked up`, "The site could not be marked up.")}>
              Mark up · resolve {site.alert_count} alert{site.alert_count === 1 ? "" : "s"}
            </Button>
          )}
        </section>

        {options.length > 0 && (
          <fieldset>
            <legend className="mb-2 text-[10px] font-semibold tracking-[.1em] text-fg-muted uppercase">Workflow status</legend>
            <div role="radiogroup" className="grid gap-1.5">
              {options.map(option => {
                const disabled = option.id !== "maintenance" && !hasAlerts;
                return (
                  <label key={option.id} className={cx("flex items-center gap-3 rounded-sm border px-3 py-2 transition-colors",
                    workflow === option.id ? "border-accent-cyan/60 bg-accent-cyan/10" : "border-line hover:bg-surface-raised/60",
                    disabled ? "cursor-not-allowed opacity-50" : "cursor-pointer")}>
                    <input type="radio" name="site-workflow" value={option.id} checked={workflow === option.id} disabled={disabled}
                      onChange={() => setWorkflow(option.id)} className="size-4 shrink-0 accent-accent-cyan" />
                    {option.id === "maintenance"
                      ? <span className="size-2.5 shrink-0 rounded-full border-2 border-accent-blue" aria-hidden />
                      : <span className="size-2.5 shrink-0 rounded-full border border-white/70" style={{ background: SITE_STATUS[option.id].swatch }} aria-hidden />}
                    <span className="min-w-0">
                      <span className="block text-[13px] text-fg">{option.label}</span>
                      <span className="block text-[11px] text-fg-muted">{option.hint}</span>
                    </span>
                  </label>
                );
              })}
            </div>
            {!hasAlerts && permissions.dispatch && <p className="mt-2 text-[11px] text-fg-muted">Investigation and dispatch statuses need an active alert.</p>}
          </fieldset>
        )}

        {permissions.maintain && workflow === "maintenance" && (
          <div className="grid gap-3 sm:grid-cols-[180px_minmax(0,1fr)]">
            <Field label="Estimated restoration (ETR)"><Input type="date" value={etr} onChange={event => setEtr(event.target.value)} /></Field>
            <Field label="Maintenance notes"><Textarea rows={2} className="min-h-9" value={reason} onChange={event => setReason(event.target.value)} /></Field>
          </div>
        )}

        {options.length === 0 && !permissions.acknowledge && <Notice>Your current access lets you view this site but not change its status.</Notice>}
        {site.status_modified_by && (
          <p className="text-[11px] text-fg-muted">
            Last changed by <strong className="font-semibold text-fg-secondary">{site.status_modified_by}</strong>
            {site.status_modified_at && <> · {formatTimeInChicago(site.status_modified_at)}</>}
          </p>
        )}
        {error && <Notice tone="danger">{error}</Notice>}
      </div>
    </Dialog>
  );
}
