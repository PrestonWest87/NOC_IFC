import { useMemo, useState, type FormEvent } from "react";
import { useMutation } from "@tanstack/react-query";
import { CheckCircle2, Send } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Badge } from "../../components/ui/Badge";
import { EmptyState, Skeleton, Stat, Table, Td, Th } from "../../components/ui/Data";
import { Field, Input } from "../../components/ui/Form";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";
import { formatDt, hazardText, priorityTier, type AffectedSite } from "./geo";
import type { RegionalData } from "./useRegionalData";
import { EMAIL_OFF, useIntegrations } from "../../hooks/useSystemStatus";
import { ForecastOutlook } from "./ForecastOutlook";

const SITREP_LIMIT = 50;

/** Every site–hazard intersection for the filtered sites, with counts and the priority SitRep broadcast. */
export function HazardTab({ data, canSendEmail }: { data: RegionalData; canSendEmail: boolean }) {
  const rows = useMemo(() => {
    const seen = new Set<string>();
    return data.affectedSites
      .filter(site => {
        const key = `${site["Monitored Site"]}|${site.Hazard}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      })
      .sort((a, b) => (priorityTier(a.Priority) - priorityTier(b.Priority))
        || String(b.Severity || "").localeCompare(String(a.Severity || ""))
        || String(a["Monitored Site"] || "").localeCompare(String(b["Monitored Site"] || "")));
  }, [data.affectedSites]);

  const sitesAt = (tier?: number) => new Set(rows.filter(row => tier === undefined || priorityTier(row.Priority) === tier).map(row => row["Monitored Site"])).size;
  const p1 = sitesAt(1);

  if (!data.analytics && (data.locationsLoading || data.compileLoading)) return <Skeleton className="h-96" />;

  return (
    <div className="grid gap-5">
      <section aria-label="Hazard summary" className="grid grid-cols-2 gap-px border border-line bg-line md:grid-cols-4">
        {[
          { label: "Sites impacted", value: sitesAt(), tone: sitesAt() ? "warning" as const : "success" as const },
          { label: "P1 impacts", value: p1, hint: p1 ? "High risk" : "Clear", tone: p1 ? "danger" as const : "success" as const },
          { label: "P2 impacts", value: sitesAt(2) },
          { label: "Unique hazards", value: new Set(rows.map(row => row.Hazard)).size },
        ].map(item => <div key={item.label} className="bg-card px-5 py-4"><Stat label={item.label} value={item.value} hint={item.hint} tone={item.tone} /></div>)}
      </section>

      <ForecastOutlook data={data} view="hazard" canSendEmail={canSendEmail} />

      <Panel flush title="Site and hazard intersections" description="Active weather and hazard geometry against the filtered monitored sites"
        action={<Badge tone={rows.length ? "warning" : "success"}>{rows.length}</Badge>}>
        {rows.length === 0
          ? <EmptyState icon={CheckCircle2} title="All clear" description="No monitored site intersects active severe-weather or hazard geometry under the current filters." />
          : (
            <div className="max-h-[560px] overflow-y-auto">
              <Table minWidth={860} compact>
                <thead className="sticky top-0 z-10 bg-card"><tr><Th>Site</Th><Th>Priority</Th><Th>District</Th><Th>Type</Th><Th>Hazard</Th><Th>Severity</Th><Th>Expires</Th></tr></thead>
                <tbody>
                  {rows.map((row: AffectedSite) => (
                    <tr key={`${row["Monitored Site"]}|${row.Hazard}`}>
                      <Td className="font-medium text-fg">{row["Monitored Site"]}</Td>
                      <Td><Badge tone={priorityTier(row.Priority) === 1 ? "danger" : priorityTier(row.Priority) === 2 ? "alert" : "neutral"}>P{priorityTier(row.Priority)}</Badge></Td>
                      <Td>{row.District || "—"}</Td>
                      <Td>{row.Type || "—"}</Td>
                      <Td className="max-w-[320px] text-fg">{hazardText(row.Hazard)}</Td>
                      <Td>{row.Severity || "—"}</Td>
                      <Td className="whitespace-nowrap">{row.HazardExpires ? formatDt(row.HazardExpires) : "—"}</Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            </div>
          )}
      </Panel>

      {canSendEmail && <HazardSitrepForm rows={rows} />}
    </div>
  );
}

/** HTML SitRep of the top intersections (priority order), built by the server. */
function HazardSitrepForm({ rows }: { rows: AffectedSite[] }) {
  const { email } = useIntegrations();
  const [to, setTo] = useState("");
  const send = useMutation({
    mutationFn: () => api.post<{ status?: string; message?: string }>("/email/hazard-sitrep", {
      to,
      sites: rows.slice(0, SITREP_LIMIT).map(row => ({ site: String(row["Monitored Site"] || ""), priority: String(row.Priority || ""), hazard: String(row.Hazard || ""), severity: String(row.Severity || "") })),
    }).then(r => r.data),
    onSuccess: result => result.status === "ok"
      ? toast({ tone: "success", title: "Hazard SitRep sent", message: `Sent to ${to}` })
      : toast({ tone: "danger", title: "SitRep not sent", message: result.message || "SMTP send failed." }),
    onError: error => toast({ tone: "danger", title: "SitRep not sent", message: getApiErrorMessage(error, "SMTP send failed.") }),
  });
  return (
    <Panel title={<span className="inline-flex items-center gap-2"><Send className="size-4 text-fg-muted" aria-hidden />Priority hazard SitRep</span>}
      description={`Emails an HTML summary of the first ${SITREP_LIMIT} intersections in priority order.`}>
      <form className="flex max-w-3xl flex-col gap-3 sm:flex-row sm:items-end" onSubmit={(event: FormEvent) => { event.preventDefault(); send.mutate(); }}>
        <Field label="Recipients" hint="Separate multiple addresses with commas." className="flex-1"><Input value={to} onChange={e => setTo(e.target.value)} placeholder="leadership@example.com" required /></Field>
        <Button type="submit" variant="primary" icon={Send} loading={send.isPending} disabled={!to.trim() || !email} title={email ? undefined : EMAIL_OFF} className="sm:mb-[22px]">Send SitRep</Button>
      </form>
    </Panel>
  );
}
