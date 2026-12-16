import { useMemo, useState } from "react";
import { BookOpen, FileDown, RefreshCw, Search } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Notice } from "../../components/ui/Badge";
import { EmptyState, SegmentedControl, Skeleton } from "../../components/ui/Data";
import { Input, Select } from "../../components/ui/Form";
import { getApiErrorMessage } from "../../utils/api";
import { csvSafe, downloadCsv } from "../../utils/csv";
import { cx } from "../../utils/cx";
import { chicagoDateString, formatInChicago } from "../../utils/timezone";
import { EntryDialog, EntryList } from "./EntryList";
import { addDays, useLogEntries, useLogRoles, type ShiftLogEntry } from "./logbook";

const RANGES = [{ id: "1", label: "Today" }, { id: "7", label: "7 days" }, { id: "30", label: "30 days" }, { id: "90", label: "90 days" }] as const;

const dayHeading = (day: string) =>
  new Date(`${day}T12:00:00`).toLocaleDateString("en-US", { weekday: "long", month: "long", day: "numeric", year: "numeric" });

/** Past entries over a date range, searchable, exportable, and grouped by Central calendar day; View All Shift Log Roles adds the role filter. */
export function HistoryTab({ canAllRoles }: { canAllRoles: boolean }) {
  const today = chicagoDateString();
  const [from, setFrom] = useState(() => addDays(today, -6));
  const [to, setTo] = useState(today);
  const [role, setRole] = useState("All");
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<ShiftLogEntry | null>(null);
  const roles = useLogRoles();
  const query = useLogEntries(role, from, to);

  const visible = useMemo(() => {
    const needle = search.trim().toLowerCase();
    const entries = query.data ?? [];
    return needle
      ? entries.filter(entry => [entry.analyst, entry.content, entry.shift_period, entry.author_role].some(value => value?.toLowerCase().includes(needle)))
      : entries;
  }, [query.data, search]);
  const days = useMemo(() => {
    const byDay = new Map<string, ShiftLogEntry[]>();
    for (const entry of visible) {
      const day = entry.created_at ? chicagoDateString(entry.created_at) : "Undated";
      byDay.set(day, [...(byDay.get(day) ?? []), entry]);
    }
    return [...byDay.entries()];
  }, [visible]);

  const range = to === today ? RANGES.find(option => addDays(today, 1 - Number(option.id)) === from)?.id : undefined;
  const setRange = (id: string) => { setFrom(addDays(today, 1 - Number(id))); setTo(today); };
  const exportCsv = () => downloadCsv(
    `NOC_ShiftLogs_${role.toUpperCase()}_${from}_to_${to}.csv`,
    ["Local_Time", "Analyst", "Role", "Shift_Period", "Content"],
    visible.map(entry => [formatInChicago(entry.created_at, undefined, ""), entry.analyst, entry.author_role?.toUpperCase(), entry.shift_period, entry.content]
      .map(value => csvSafe(String(value ?? "")))),
  );

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <label className="relative w-full sm:w-[300px]">
          <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-muted" aria-hidden />
          <Input type="search" value={search} onChange={e => setSearch(e.target.value)} placeholder="Search analyst, notes, or shift" aria-label="Search entries" className="pl-9" />
        </label>
        <div className="w-40"><Input type="date" value={from} max={to} onChange={e => e.target.value && setFrom(e.target.value)} aria-label="From date" /></div>
        <span className="text-[11px] text-fg-muted">to</span>
        <div className="w-40"><Input type="date" value={to} min={from} max={today} onChange={e => e.target.value && setTo(e.target.value)} aria-label="To date" /></div>
        <SegmentedControl label="Date range" options={RANGES} value={range ?? ""} onChange={setRange} />
        {canAllRoles && (
          <Select value={role} onChange={e => setRole(e.target.value)} aria-label="Role" className="w-36">
            <option value="All">All roles</option>
            {(roles.data ?? []).map(option => <option key={option}>{option}</option>)}
          </Select>
        )}
        <div className="flex items-center gap-1 sm:ml-auto">
          <span className="mr-2 text-[11px] text-fg-muted">{visible.length === (query.data?.length ?? 0) ? `${visible.length} entries` : `${visible.length} of ${query.data?.length} entries`}</span>
          <Button size="sm" variant="ghost" icon={RefreshCw} loading={query.isFetching} onClick={() => query.refetch()}>Refresh</Button>
          <Button size="sm" icon={FileDown} disabled={visible.length === 0} onClick={exportCsv}>Export CSV</Button>
        </div>
      </div>

      <Panel flush>
        {query.isLoading ? <div className="p-5"><Skeleton className="h-80" /></div>
          : query.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(query.error, "The log could not be loaded.")}</Notice></div>
          : days.length === 0 ? <EmptyState icon={BookOpen} title="No entries" description={query.data?.length ? "Nothing matches the search." : "Nothing was logged in this date range."} />
          : (
            <div className={cx("transition-opacity", query.isPlaceholderData && "opacity-60")}>
              {days.map(([day, entries]) => (
                <section key={day} aria-label={day === "Undated" ? day : dayHeading(day)} className="border-b border-line last:border-b-0">
                  <h3 className="sticky top-0 z-10 flex items-baseline justify-between gap-3 border-b border-line bg-surface-raised/80 px-5 py-2 backdrop-blur-sm">
                    <span className="text-xs font-semibold text-fg">{day === "Undated" ? day : dayHeading(day)}</span>
                    <span className="text-[11px] text-fg-muted">{entries.length} {entries.length === 1 ? "entry" : "entries"}</span>
                  </h3>
                  <EntryList entries={entries} onSelect={setSelected} />
                </section>
              ))}
            </div>
          )}
      </Panel>

      <EntryDialog entry={selected} onClose={() => setSelected(null)} />
    </div>
  );
}
