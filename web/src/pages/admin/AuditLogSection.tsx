import { useMemo, useState } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { ClipboardList, RefreshCw, Search } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { Badge, Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton, Table, Td, Th } from "../../components/ui/Data";
import { Panel } from "../../components/ui/PageShell";
import { Input } from "../../components/ui/Form";
import api, { getApiErrorMessage } from "../../utils/api";
import { formatInChicago } from "../../utils/timezone";

type AuditEvent = {
  id: number;
  actor_user_id: number | null;
  actor_username: string | null;
  actor_full_name: string | null;
  subject_user_id: number | null;
  subject_username: string | null;
  subject_full_name: string | null;
  event_type: string;
  event_detail: string;
  created_at: string;
};
type AuditPage = { events: AuditEvent[]; next_before_id: number | null };
type EventDetail = Record<string, unknown>;

/** Paged account, configuration, resource, email, and page/tab-view events. */
export function AuditLogSection() {
  const [search, setSearch] = useState("");
  const audit = useInfiniteQuery({
    queryKey: ["audit-log"],
    initialPageParam: null as number | null,
    queryFn: ({ pageParam }) => api.get<AuditPage>("/audit-log", {
      params: { limit: 100, ...(pageParam === null ? {} : { before_id: pageParam }) },
    }).then(response => response.data),
    getNextPageParam: page => page.next_before_id ?? undefined,
  });
  const events = audit.data?.pages.flatMap(page => page.events) ?? [];
  const visible = useMemo(() => {
    const needle = search.trim().toLowerCase();
    if (!needle) return events;
    return events.filter(event => [event.actor_full_name, event.actor_username, event.subject_full_name,
      event.subject_username, event.event_type, eventArea(event), event.event_detail].some(value => value?.toLowerCase().includes(needle)));
  }, [events, search]);

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <label className="relative w-full sm:w-[360px]">
          <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-muted" aria-hidden />
          <Input type="search" value={search} onChange={event => setSearch(event.target.value)}
            placeholder="Search users, pages, tabs, or events" aria-label="Search audit events" className="pl-9" />
        </label>
        <span className="text-[11px] text-fg-muted sm:ml-auto">
          {events.length ? `${visible.length} of ${events.length} loaded events${audit.hasNextPage ? " · more available" : ""} · kept 30 days` : "Newest events first · kept 30 days"}
        </span>
        <Button size="sm" variant="ghost" icon={RefreshCw} loading={audit.isFetching} onClick={() => void audit.refetch()}>Refresh</Button>
      </div>

      <Panel flush>
        {audit.isPending ? <div className="p-5"><Skeleton className="h-64" /></div>
          : audit.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(audit.error, "The audit log could not be loaded.")}</Notice></div>
          : visible.length === 0 ? <EmptyState icon={ClipboardList} title={events.length ? "No matching audit events" : "No audit events yet"}
            description={events.length ? "Try a different search." : "Page and sub-tab visits and recorded changes will appear here."} />
          : (
            <Table minWidth={980}>
              <thead><tr><Th>Time</Th><Th>Actor / subject</Th><Th>Page / tab</Th><Th>Event</Th><Th>Details</Th></tr></thead>
              <tbody>
                {visible.map(event => (
                  <tr key={event.id}>
                    <Td className="whitespace-nowrap tabular-nums">{formatInChicago(event.created_at, undefined, "—")}</Td>
                    <Td className="min-w-40">
                      <span className="block font-semibold text-fg">{userLabel(event.actor_full_name, event.actor_username, event.actor_user_id)}</span>
                      {(event.subject_full_name || event.subject_username || event.subject_user_id != null) && (
                        <span className="mt-0.5 block text-[10px] text-fg-muted">Subject: {userLabel(event.subject_full_name, event.subject_username, event.subject_user_id)}</span>
                      )}
                    </Td>
                    <Td className="min-w-40 text-xs">{eventArea(event)}</Td>
                    <Td><Badge tone={event.event_type === "page_viewed" ? "neutral" : "info"}>{event.event_type.replace(/_/g, " ")}</Badge></Td>
                    <Td className="min-w-56">
                      <details>
                        <summary className="cursor-pointer text-xs font-semibold text-accent-cyan">View details</summary>
                        <pre className="mt-2 max-h-80 max-w-[560px] overflow-auto rounded-sm border border-line bg-canvas/50 p-3 font-mono text-[10px] leading-4 whitespace-pre-wrap text-fg-secondary [overflow-wrap:anywhere]">{prettyDetail(event.event_detail)}</pre>
                      </details>
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
      </Panel>

      {audit.hasNextPage && <Button variant="secondary" loading={audit.isFetchingNextPage} onClick={() => void audit.fetchNextPage()} className="justify-self-center">Load older events</Button>}
    </div>
  );
}

function detailObject(value: string): EventDetail | null {
  try {
    const detail: unknown = JSON.parse(value);
    return detail !== null && typeof detail === "object" && !Array.isArray(detail) ? detail as EventDetail : null;
  } catch {
    return null;
  }
}

function eventArea(event: AuditEvent): string {
  const detail = detailObject(event.event_detail);
  const page = typeof detail?.page === "string" ? detail.page : legacyArea(event.event_type);
  const tab = typeof detail?.tab_label === "string" ? detail.tab_label : null;
  return [page, tab].filter(Boolean).join(" · ") || "—";
}

function legacyArea(eventType: string): string | null {
  if (eventType.startsWith("resource_")) return "Resource Allocation";
  if (eventType.startsWith("operational_email_")) return "Operational Email";
  if (["password_reset_", "recovery_email_", "email_change_", "account_type_", "user_", "role_", "invitation_", "registration_invite_"]
    .some(prefix => eventType.startsWith(prefix))) return "Settings & Admin";
  if (["scheduler_", "operational_settings_", "operational_integration_", "settings_", "facility_", "asset_"]
    .some(prefix => eventType.startsWith(prefix))) return "Settings & Admin";
  return null;
}

function userLabel(fullName: string | null, username: string | null, userId: number | null): string {
  return fullName || username || (userId === null ? "System" : `User ${userId}`);
}

function prettyDetail(value: string): string {
  try {
    return JSON.stringify(JSON.parse(value), null, 2);
  } catch {
    return value;
  }
}
