import { Fragment, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ChevronDown, ExternalLink, RefreshCw, Search, ShieldAlert } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Badge, Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton, Stat, Table, Td, Th } from "../../components/ui/Data";
import { Input } from "../../components/ui/Form";
import type { Tone } from "../../components/ui/tones";
import api, { getApiErrorMessage } from "../../utils/api";
import { chicagoDateString } from "../../utils/timezone";
import { cx } from "../../utils/cx";
import { TrendChart } from "../dashboard/TrendChart";
import { useSourceSync } from "./sync";

type Kev = {
  id?: number;
  cve_id: string;
  vendor?: string;
  product?: string;
  vulnerability_name?: string;
  date_added?: string | null;
  description?: string;
  required_action?: string;
  due_date?: string | null;
};

const DAY = 86_400_000;

/** Whole days from today (Central) to a `YYYY-MM-DD…` date; negative is in the past. */
function daysFromToday(value: string | null | undefined, today: string) {
  if (!value) return null;
  const days = Math.round((Date.parse(value.slice(0, 10)) - Date.parse(today)) / DAY);
  return Number.isNaN(days) ? null : days;
}

function dueLabel(days: number | null): { text: string; tone: Tone } {
  if (days === null) return { text: "—", tone: "neutral" };
  if (days < 0) return { text: `${-days}d overdue`, tone: "danger" };
  if (days === 0) return { text: "Due today", tone: "danger" };
  return { text: `${days}d`, tone: days <= 7 ? "warning" : "neutral" };
}

/** CISA known exploited vulnerabilities added in the last 30 days. */
/** CISA catalog dates are calendar days ("2026-12-10"); format them as such, not as UTC instants (which read a day early in Chicago). */
function calendarDate(value?: string | null) {
  const match = value?.match(/^(\d{4})-(\d{2})-(\d{2})/);
  return match ? new Date(Number(match[1]), Number(match[2]) - 1, Number(match[3])).toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" }) : "—";
}

export function KevTab({ canSync }: { canSync: boolean }) {
  const query = useQuery({
    queryKey: ["cves", 30],
    queryFn: () => api.get<Kev[]>("/threat/cves", { params: { limit: 200, days_back: 30 } }).then(r => r.data),
    refetchInterval: 300000,
  });
  const sync = useSourceSync("/threat/sync-cisa-kev", "CISA KEV sync", [["cves"], ["cves-dash"]]);
  const [filter, setFilter] = useState("");
  const [openId, setOpenId] = useState<string | null>(null);
  const today = chicagoDateString();

  const kevs = useMemo(() => query.data ?? [], [query.data]);
  const visible = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    if (!needle) return kevs;
    return kevs.filter(kev => [kev.cve_id, kev.vendor, kev.product, kev.vulnerability_name].some(field => field?.toLowerCase().includes(needle)));
  }, [kevs, filter]);

  const stats = useMemo(() => {
    const added = kevs.map(kev => daysFromToday(kev.date_added, today)).filter((days): days is number => days !== null);
    const due = kevs.map(kev => daysFromToday(kev.due_date, today)).filter((days): days is number => days !== null);
    // Five 7-day buckets ending today, oldest first.
    const weeks = [4, 3, 2, 1, 0].map(index => {
      const start = new Date(Date.parse(today) - (index * 7 + 6) * DAY);
      return {
        week: start.toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" }),
        added: added.filter(days => -days >= index * 7 && -days < index * 7 + 7).length,
      };
    });
    return { lastWeek: added.filter(days => days > -7).length, dueSoon: due.filter(days => days >= 0 && days <= 7).length, overdue: due.filter(days => days < 0).length, weeks };
  }, [kevs, today]);

  return (
    <div className="grid gap-5">
      <section aria-label="KEV summary" className="flex flex-col gap-4 border-b border-line pb-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex flex-wrap gap-x-8 gap-y-3 sm:gap-0 sm:divide-x sm:divide-line">
          <Stat className="sm:pr-5" label="Added · 30 days" value={query.isLoading ? "—" : kevs.length} />
          <Stat className="sm:px-5" label="Added · 7 days" value={query.isLoading ? "—" : stats.lastWeek} tone={stats.lastWeek > 0 ? "warning" : "neutral"} />
          <Stat className="sm:px-5" label="Due within 7 days" value={query.isLoading ? "—" : stats.dueSoon} tone={stats.dueSoon > 0 ? "warning" : "neutral"} />
          <Stat className="sm:pl-5" label="Past due" value={query.isLoading ? "—" : stats.overdue} tone={stats.overdue > 0 ? "danger" : "neutral"} />
        </div>
        {canSync && <Button size="sm" icon={RefreshCw} loading={sync.pending} disabled={sync.coolingDown} onClick={sync.run}>{sync.coolingDown ? "Synced" : "Sync CISA KEV"}</Button>}
      </section>

      <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 xl:grid-cols-[minmax(0,1.4fr)_minmax(320px,.7fr)]">
        <Panel flush title="Known exploited vulnerabilities" description="Federal due dates from the CISA catalog · select a row for details"
          action={
            <label className="relative">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-fg-muted" aria-hidden />
              <Input type="search" value={filter} onChange={e => setFilter(e.target.value)} placeholder="Filter" aria-label="Filter vulnerabilities" className="h-8 w-36 pr-2 pl-8 text-xs sm:w-56" />
            </label>
          }>
          {query.isLoading ? <div className="p-5"><Skeleton className="h-72" /></div>
            : query.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(query.error, "KEVs could not be loaded.")}</Notice></div>
            : visible.length === 0 ? <EmptyState icon={ShieldAlert} title={kevs.length ? "No matches" : "No KEVs in the last 30 days"} description={kevs.length ? "Try a different filter." : canSync ? "Sync the CISA KEV catalog to refresh." : undefined} />
            : (
              <Table minWidth={720} compact>
                <thead><tr><Th className="w-8" /><Th>CVE</Th><Th>Vendor · product</Th><Th>Vulnerability</Th><Th>Added</Th><Th>Due</Th></tr></thead>
                <tbody>
                  {visible.map(kev => {
                    const open = openId === kev.cve_id;
                    const due = dueLabel(daysFromToday(kev.due_date, today));
                    return (
                      <Fragment key={kev.cve_id}>
                        <tr onClick={() => setOpenId(open ? null : kev.cve_id)} className={cx("cursor-pointer transition-colors hover:bg-surface-raised/60", open && "bg-surface-raised")}>
                          <Td>
                            <button type="button" aria-expanded={open} aria-label={`${open ? "Hide" : "Show"} details for ${kev.cve_id}`} onClick={event => { event.stopPropagation(); setOpenId(open ? null : kev.cve_id); }}
                              className="grid size-6 place-items-center rounded-sm text-fg-muted hover:text-fg">
                              <ChevronDown className={cx("size-4 transition-transform", open && "rotate-180")} aria-hidden />
                            </button>
                          </Td>
                          <Td className="font-mono font-semibold whitespace-nowrap text-accent-cyan">{kev.cve_id}</Td>
                          <Td className="text-fg">{[kev.vendor, kev.product].filter(Boolean).join(" · ")}</Td>
                          <Td className="max-w-[280px] truncate" title={kev.vulnerability_name}>{kev.vulnerability_name}</Td>
                          <Td className="whitespace-nowrap">{calendarDate(kev.date_added)}</Td>
                          <Td><Badge tone={due.tone}>{due.text}</Badge></Td>
                        </tr>
                        {open && (
                          <tr className="bg-canvas/40">
                            <Td colSpan={6} className="px-5 py-4">
                              <div className="grid max-w-4xl gap-3 text-xs leading-5">
                                {kev.description && <p className="text-fg-secondary">{kev.description}</p>}
                                {kev.required_action && <p><span className="font-semibold text-fg">Required action · </span><span className="text-fg-secondary">{kev.required_action}</span></p>}
                                <a href={`https://nvd.nist.gov/vuln/detail/${kev.cve_id}`} target="_blank" rel="noopener noreferrer" className="inline-flex w-fit items-center gap-1 font-medium text-accent-cyan hover:underline">
                                  View in NVD<ExternalLink className="size-3.5" aria-hidden />
                                </a>
                              </div>
                            </Td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </Table>
            )}
        </Panel>

        <Panel title="New KEVs by week" description="Catalog additions · last 5 weeks">
          {query.isLoading ? <Skeleton className="h-52" /> : <TrendChart data={stats.weeks} xKey="week" series={[{ key: "added", name: "Added", color: "var(--accent-yellow)" }]} height={210} />}
        </Panel>
      </div>
    </div>
  );
}
