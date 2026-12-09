import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Inbox, RefreshCw, Search } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Badge, Notice } from "../../components/ui/Badge";
import { Dialog } from "../../components/ui/Dialog";
import { EmptyState, Skeleton, Table, Td, Th } from "../../components/ui/Data";
import { Input } from "../../components/ui/Form";
import api, { getApiErrorMessage } from "../../utils/api";
import { formatInChicago } from "../../utils/timezone";
import { HISTORY_KEY, templateLabel, useTemplates, type DeliveryDetail, type DeliveryRow } from "./email";

/** The latest 100 delivery attempts, searchable, with the full message snapshot in a dialog. */
export function HistoryTab() {
  const templates = useTemplates();
  const history = useQuery({ queryKey: HISTORY_KEY, queryFn: () => api.get<DeliveryRow[]>("/operational-email/history").then(response => response.data) });
  const [search, setSearch] = useState("");
  const [openId, setOpenId] = useState<number | null>(null);

  const visible = useMemo(() => {
    const needle = search.trim().toLowerCase();
    const rows = history.data ?? [];
    return needle
      ? rows.filter(row => [row.subject, row.to.join(" "), templateLabel(templates.data?.templates, row.template_key), row.error_message].some(value => value?.toLowerCase().includes(needle)))
      : rows;
  }, [history.data, search, templates.data]);

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <label className="relative w-full sm:w-[320px]">
          <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-muted" aria-hidden />
          <Input type="search" value={search} onChange={event => setSearch(event.target.value)} placeholder="Search subject, recipient, or template" aria-label="Search deliveries" className="pl-9" />
        </label>
        <div className="flex items-center gap-1 sm:ml-auto">
          {history.data && <span className="mr-2 text-[11px] text-fg-muted">{visible.length === history.data.length ? `${visible.length} deliveries` : `${visible.length} of ${history.data.length} deliveries`} · kept 30 days</span>}
          <Button size="sm" variant="ghost" icon={RefreshCw} loading={history.isFetching} onClick={() => history.refetch()}>Refresh</Button>
        </div>
      </div>

      <Panel flush>
        {history.isLoading ? <div className="p-5"><Skeleton className="h-64" /></div>
          : history.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(history.error, "Delivery history could not be loaded.")}</Notice></div>
          : visible.length === 0 ? <EmptyState icon={Inbox} title={history.data?.length ? "No matching deliveries" : "Nothing sent yet"} description={history.data?.length ? "Nothing matches the search." : "Sent and failed emails appear here."} />
          : (
            <Table minWidth={820}>
              <thead><tr><Th>Time</Th><Th>Email</Th><Th>To</Th><Th>Result</Th></tr></thead>
              <tbody>
                {visible.map(row => (
                  <tr key={row.id}>
                    <Td className="whitespace-nowrap tabular-nums">{formatInChicago(row.sent_at || row.attempted_at, undefined, "—")}</Td>
                    <Td className="max-w-[380px]">
                      <button type="button" onClick={() => setOpenId(row.id)} className="block max-w-full truncate text-left font-semibold text-fg hover:text-accent-cyan">{row.subject || "(no subject)"}</button>
                      <p className="mt-0.5 text-[11px] text-fg-muted">{templateLabel(templates.data?.templates, row.template_key)}{row.bcc_copy_only ? " · Bcc copy, circuit details filtered" : ""}</p>
                    </Td>
                    <Td className="max-w-[240px] truncate">{row.to.join(", ") || (row.bcc_copy_only ? "Bcc only" : "—")}</Td>
                    <Td>
                      <Badge tone={row.status === "sent" ? "success" : "danger"}>{row.status}</Badge>
                      {row.error_message && <p className="mt-1 max-w-[240px] text-[11px] text-accent-red">{row.error_message}</p>}
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
      </Panel>

      <DeliveryDialog id={openId} onClose={() => setOpenId(null)} />
    </div>
  );
}

function DeliveryDialog({ id, onClose }: { id: number | null; onClose: () => void }) {
  const detail = useQuery({
    queryKey: ["operational-email-delivery", id],
    queryFn: () => api.get<DeliveryDetail>(`/operational-email/history/${id}`).then(response => response.data),
    enabled: id !== null,
  });
  const data = detail.data;
  const rows: [string, string][] = data ? [
    ["From", data.sender_address || "—"],
    ["To", data.to.join(", ") || (data.bcc_copy_only ? "Bcc-only copy" : "—")],
    ["Cc", data.cc.join(", ") || "—"],
    ["Bcc", data.bcc.join(", ") || "—"],
    ...(data.group_company ? [["Company", data.group_company] as [string, string]] : []),
    ["Signature", data.signature_name || "None"],
    ["Attachments", data.attachment_names.join(", ") || "None"],
    ["Sender", data.smtp_provider === "gmail" ? "Gmail (retired)" : "SMTP"],
  ] : [];

  return (
    <Dialog open={id !== null} onClose={onClose} size="lg" title={data?.subject || "Delivery"}
      description={data && `${data.status === "sent" ? "Sent" : `Failed (${data.status})`} ${formatInChicago(data.sent_at || data.attempted_at, undefined, "")}${data.bcc_copy_only ? " · circuit details filtered" : ""}`}>
      {detail.isLoading ? <Skeleton className="h-48" />
        : detail.isError ? <Notice tone="danger">{getApiErrorMessage(detail.error, "The delivery could not be loaded.")}</Notice>
        : data && (
          <div className="grid gap-4">
            {data.error_message && <Notice tone="danger">{data.error_message}</Notice>}
            <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-xs">
              {rows.map(([label, value]) => (
                <div key={label} className="contents">
                  <dt className="text-fg-muted">{label}</dt>
                  <dd className="break-words text-fg">{value}</dd>
                </div>
              ))}
            </dl>
            <pre className="rounded-sm border border-line bg-canvas/50 p-3 font-mono text-xs leading-5 whitespace-pre-wrap text-fg-secondary [overflow-wrap:anywhere]">{data.body}</pre>
          </div>
        )}
    </Dialog>
  );
}
