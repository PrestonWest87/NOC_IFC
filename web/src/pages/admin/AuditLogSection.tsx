import { Fragment, useMemo, useState } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { ChevronRight, ClipboardList, RefreshCw, Search } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { Badge, Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton, Table, Td, Th } from "../../components/ui/Data";
import { Panel } from "../../components/ui/PageShell";
import { Input, Select } from "../../components/ui/Form";
import api, { getApiErrorMessage } from "../../utils/api";
import { cx } from "../../utils/cx";
import { formatInChicago, formatTimeInChicago } from "../../utils/timezone";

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
type EventGroup = { key: number; events: AuditEvent[] };

/** Server-side categories (`category` query values); Account is every event type the others do not claim. */
const CATEGORIES = [
  { id: "account", label: "Account" },
  { id: "settings", label: "Settings" },
  { id: "resources", label: "Resources" },
  { id: "email", label: "Email" },
  { id: "page_views", label: "Page views" },
] as const;
const DEFAULT_CATEGORIES = CATEGORIES.map(category => category.id).filter(id => id !== "page_views");
/** Consecutive events by the same user and of the same type this close together collapse into one row. */
const RUN_GAP_MS = 30 * 60 * 1000;

/** Paged account, configuration, resource, email, and page/tab-view events, filtered by category and user, with repeats collapsed. */
export function AuditLogSection() {
  const [search, setSearch] = useState("");
  const [categories, setCategories] = useState<string[]>(DEFAULT_CATEGORIES);
  const [actor, setActor] = useState("");
  const [expanded, setExpanded] = useState<Set<number>>(new Set());
  // While a user is picked the loaded events are only theirs, so the list in use when picking is kept.
  const [pinnedActors, setPinnedActors] = useState<[string, string][] | null>(null);
  const audit = useInfiniteQuery({
    queryKey: ["audit-log", categories, actor],
    initialPageParam: null as number | null,
    queryFn: ({ pageParam }) => api.get<AuditPage>("/audit-log", {
      params: { limit: 100, category: categories, ...(actor ? { actor_user_id: actor } : {}), ...(pageParam === null ? {} : { before_id: pageParam }) },
      paramsSerializer: { indexes: null },
    }).then(response => response.data),
    getNextPageParam: page => page.next_before_id ?? undefined,
    enabled: categories.length > 0,
  });
  const events = useMemo(() => audit.data?.pages.flatMap(page => page.events) ?? [], [audit.data]);
  const loadedActors = useMemo(() => [...new Map(events.filter(event => event.actor_user_id !== null)
    .map(event => [String(event.actor_user_id), userLabel(event.actor_full_name, event.actor_username, event.actor_user_id)] as [string, string]))]
    .sort((a, b) => a[1].localeCompare(b[1])), [events]);
  const actors = pinnedActors ?? loadedActors;
  const visible = useMemo(() => {
    const needle = search.trim().toLowerCase();
    if (!needle) return events;
    return events.filter(event => [event.actor_full_name, event.actor_username, event.subject_full_name,
      event.subject_username, event.event_type, eventArea(event), event.event_detail].some(value => value?.toLowerCase().includes(needle)));
  }, [events, search]);
  const groups = useMemo(() => groupRuns(visible), [visible]);
  const toggleCategory = (id: string) => setCategories(current => current.includes(id) ? current.filter(value => value !== id) : [...current, id]);
  const toggleGroup = (key: number) => setExpanded(current => {
    const next = new Set(current);
    if (next.has(key)) next.delete(key); else next.add(key);
    return next;
  });

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <label className="relative w-full sm:w-[360px]">
          <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-muted" aria-hidden />
          <Input type="search" value={search} onChange={event => setSearch(event.target.value)}
            placeholder="Search users, pages, tabs, or events" aria-label="Search audit events" className="pl-9" />
        </label>
        <Select value={actor} onChange={event => { setPinnedActors(event.target.value ? actors : null); setActor(event.target.value); }} aria-label="Filter by user" className="h-9 w-48 text-xs">
          <option value="">All users</option>
          {actors.map(([id, label]) => <option key={id} value={id}>{label}</option>)}
        </Select>
        <span className="text-[11px] text-fg-muted sm:ml-auto">
          {events.length ? `${visible.length} of ${events.length} loaded events${audit.hasNextPage ? " · more available" : ""}` : "Newest events first"}
        </span>
        <Button size="sm" variant="ghost" icon={RefreshCw} loading={audit.isFetching} onClick={() => void audit.refetch()}>Refresh</Button>
      </div>
      <div role="group" aria-label="Event categories" className="flex flex-wrap gap-1.5">
        {CATEGORIES.map(category => {
          const on = categories.includes(category.id);
          return (
            <button key={category.id} type="button" aria-pressed={on} onClick={() => toggleCategory(category.id)}
              className={cx("rounded-sm border px-2 py-1 text-[11px] transition-colors", on ? "border-accent-cyan/60 bg-accent-cyan/10 text-fg" : "border-line text-fg-muted hover:text-fg")}>
              {category.label}
            </button>
          );
        })}
      </div>

      <Panel flush>
        {categories.length === 0 ? <EmptyState icon={ClipboardList} title="No categories selected" description="Select at least one category above." />
          : audit.isPending ? <div className="p-5"><Skeleton className="h-64" /></div>
          : audit.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(audit.error, "The audit log could not be loaded.")}</Notice></div>
          : visible.length === 0 ? <EmptyState icon={ClipboardList} title={events.length ? "No matching audit events" : "No audit events yet"}
            description={events.length ? "Try a different search." : "No events in the selected categories. Page views are hidden until you select Page views."} />
          : (
            <Table minWidth={980}>
              <thead><tr><Th>Time</Th><Th>Actor / subject</Th><Th>Page / tab</Th><Th>Event</Th><Th>Details</Th></tr></thead>
              <tbody>
                {groups.map(group => {
                  const open = expanded.has(group.key);
                  if (group.events.length === 1) return <EventRow key={group.key} event={group.events[0]} />;
                  const [newest] = group.events;
                  const oldest = group.events[group.events.length - 1];
                  return (
                    <Fragment key={group.key}>
                      <tr>
                        <Td className="whitespace-nowrap tabular-nums">
                          <button type="button" aria-expanded={open} onClick={() => toggleGroup(group.key)} className="inline-flex items-center gap-1 text-left hover:text-fg">
                            <ChevronRight className={cx("size-3.5 shrink-0 transition-transform", open && "rotate-90")} aria-hidden />
                            {formatInChicago(oldest.created_at, undefined, "—")} – {formatTimeInChicago(newest.created_at)}
                          </button>
                        </Td>
                        <Td className="min-w-40"><span className="block font-semibold text-fg">{userLabel(newest.actor_full_name, newest.actor_username, newest.actor_user_id)}</span></Td>
                        <Td className="min-w-40 text-xs">{areaSummary(group.events)}</Td>
                        <Td><span className="inline-flex items-center gap-1.5"><EventBadge type={newest.event_type} /><span className="font-mono text-[11px] text-fg-secondary">×{group.events.length}</span></span></Td>
                        <Td className="min-w-56 text-xs text-fg-muted">{open ? "Each event is listed below" : `${group.events.length} similar events · expand to see each`}</Td>
                      </tr>
                      {open && group.events.map(event => <EventRow key={event.id} event={event} nested />)}
                    </Fragment>
                  );
                })}
              </tbody>
            </Table>
          )}
      </Panel>

      {audit.hasNextPage && <Button variant="secondary" loading={audit.isFetchingNextPage} onClick={() => void audit.fetchNextPage()} className="justify-self-center">Load older events</Button>}
    </div>
  );
}

/** Newest-first events split into runs: same user and type, each within {@link RUN_GAP_MS} of the previous. */
function groupRuns(events: AuditEvent[]): EventGroup[] {
  const groups: EventGroup[] = [];
  for (const event of events) {
    const run = groups[groups.length - 1]?.events;
    const last = run?.[run.length - 1];
    if (last && last.actor_user_id === event.actor_user_id && last.event_type === event.event_type
      && Math.abs(Date.parse(last.created_at) - Date.parse(event.created_at)) <= RUN_GAP_MS) groups[groups.length - 1].events.push(event);
    else groups.push({ key: event.id, events: [event] });
  }
  return groups;
}

/** Distinct pages in a run, newest first: up to three, then a count of the rest. */
function areaSummary(events: AuditEvent[]): string {
  const areas = [...new Set(events.map(event => eventArea(event).split(" · ")[0]))];
  return areas.length <= 3 ? areas.join(", ") : `${areas.slice(0, 3).join(", ")} +${areas.length - 3} more`;
}

function EventBadge({ type }: { type: string }) {
  return <Badge tone={type === "page_viewed" ? "neutral" : "info"}>{type.replace(/_/g, " ")}</Badge>;
}

function EventRow({ event, nested = false }: { event: AuditEvent; nested?: boolean }) {
  return (
                  <tr className={cx(nested && "bg-surface-raised/30")}>
                    <Td className={cx("whitespace-nowrap tabular-nums", nested && "pl-9")}>{formatInChicago(event.created_at, undefined, "—")}</Td>
                    <Td className="min-w-40">
                      <span className="block font-semibold text-fg">{userLabel(event.actor_full_name, event.actor_username, event.actor_user_id)}</span>
                      {(event.subject_full_name || event.subject_username || event.subject_user_id != null) && (
                        <span className="mt-0.5 block text-[10px] text-fg-muted">Subject: {userLabel(event.subject_full_name, event.subject_username, event.subject_user_id)}</span>
                      )}
                    </Td>
                    <Td className="min-w-40 text-xs">{eventArea(event)}</Td>
                    <Td><EventBadge type={event.event_type} /></Td>
                    <Td className="min-w-56">
                      <details>
                        <summary className="cursor-pointer text-xs font-semibold text-accent-cyan">View details</summary>
                        <pre className="mt-2 max-h-80 max-w-[560px] overflow-auto rounded-sm border border-line bg-canvas/50 p-3 font-mono text-[10px] leading-4 whitespace-pre-wrap text-fg-secondary [overflow-wrap:anywhere]">{prettyDetail(event.event_detail)}</pre>
                      </details>
                    </Td>
                  </tr>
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
