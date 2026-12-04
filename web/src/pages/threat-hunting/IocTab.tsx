import { useMemo, useState } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Clock, ExternalLink, FileDown, RefreshCw, Search, Shield, X } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Badge, Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton, Table, Td, Th } from "../../components/ui/Data";
import { Input, Select } from "../../components/ui/Form";
import api, { getApiErrorMessage } from "../../utils/api";
import { downloadCsv } from "../../utils/csv";
import { chicagoDateString } from "../../utils/timezone";
import { cx } from "../../utils/cx";
import { csvSafe, formatDetected, IOC_TYPES, pivotLink, safeUrl, UNKNOWN_TYPE, type Ioc } from "./iocs";

const WINDOWS = [{ days: 3, label: "Last 72 hours" }, { days: 7, label: "Last 7 days" }, { days: 14, label: "Last 14 days" }, { days: 30, label: "Last 30 days" }];
const keyOf = (ioc: Ioc) => `${ioc.Type}:${ioc.Indicator}`;

/** Indicators extracted from ingested intelligence: filters, a sortable table, the type mix, and source pivots. */
export function IocTab() {
  const [days, setDays] = useState(3);
  const [search, setSearch] = useState("");
  const [hiddenTypes, setHiddenTypes] = useState<Set<string>>(new Set());
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const query = useQuery({
    queryKey: ["hunting-iocs", days],
    queryFn: () => api.get<Ioc[]>("/hunting/iocs", { params: { days_back: days } }).then(r => r.data),
    placeholderData: keepPreviousData,
    refetchInterval: 120000,
  });
  const iocs = useMemo(() => query.data ?? [], [query.data]);
  const windowLabel = WINDOWS.find(option => option.days === days)!.label;

  const counts = useMemo(() => {
    const byType = new Map<string, number>();
    for (const ioc of iocs) byType.set(ioc.Type, (byType.get(ioc.Type) ?? 0) + 1);
    return [...byType.entries()].sort((a, b) => b[1] - a[1]);
  }, [iocs]);
  const visible = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return iocs.filter(ioc => !hiddenTypes.has(ioc.Type)
      && (!needle || [ioc.Indicator, ioc.Context, ioc["Source Article"], ...(ioc.sources ?? []).map(source => source.title)].some(value => value?.toLowerCase().includes(needle))));
  }, [iocs, hiddenTypes, search]);
  const selected = visible.find(ioc => keyOf(ioc) === selectedKey) ?? null;

  const toggleType = (type: string) => setHiddenTypes(current => {
    const next = new Set(current);
    if (next.has(type)) next.delete(type); else next.add(type);
    return next;
  });
  const exportCsv = () => downloadCsv(
    `Hunt_Targets_${chicagoDateString().replace(/-/g, "")}.csv`,
    ["Type", "Indicator", "Context", "Detected (Central)", "Source Article"],
    visible.map(ioc => [ioc.Type, ioc.Indicator ?? "", ioc.Context, ioc.Detected, ioc["Source Article"]].map(value => csvSafe(String(value ?? "")))),
  );

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <label className="relative w-full sm:w-[340px]">
          <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-muted" aria-hidden />
          <Input type="search" value={search} onChange={e => setSearch(e.target.value)} placeholder="Search indicator, context, or source" aria-label="Search indicators" className="h-9 pr-3 pl-9" />
        </label>
        <Select value={days} onChange={e => setDays(Number(e.target.value))} aria-label="Time window" className="h-9 w-40">
          {WINDOWS.map(option => <option key={option.days} value={option.days}>{option.label}</option>)}
        </Select>
        <div className="flex items-center gap-1 sm:ml-auto">
          <span className="mr-2 text-[11px] text-fg-muted">{visible.length} of {iocs.length}</span>
          <Button size="sm" variant="ghost" icon={RefreshCw} loading={query.isFetching} onClick={() => query.refetch()}>Refresh</Button>
          <Button size="sm" icon={FileDown} disabled={visible.length === 0} onClick={exportCsv}>Export CSV</Button>
        </div>
      </div>

      <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 xl:grid-cols-[minmax(0,1.45fr)_minmax(340px,.75fr)]">
        <Panel flush title={`Indicators · ${windowLabel.toLowerCase()}`} description="Extracted automatically from ingested threat intelligence · select a row to inspect">
          {query.isLoading ? <div className="p-5"><Skeleton className="h-80" /></div>
            : query.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(query.error, "Indicators could not be loaded.")}</Notice></div>
            : visible.length === 0 ? <EmptyState icon={Shield} title="No indicators" description={iocs.length ? "Nothing matches the search or type filters." : `No indicators were extracted in the ${windowLabel.toLowerCase()}.`} />
            : (
              <div className={cx("max-h-[640px] overflow-y-auto transition-opacity", query.isPlaceholderData && "opacity-60")}>
                <Table minWidth={720} compact>
                  <thead className="sticky top-0 z-10 bg-card"><tr><Th>Type</Th><Th>Indicator</Th><Th>Context</Th><Th>Detected</Th><Th>Sources</Th></tr></thead>
                  <tbody>
                    {visible.map(ioc => {
                      const key = keyOf(ioc);
                      const meta = IOC_TYPES[ioc.Type] ?? UNKNOWN_TYPE;
                      const active = key === selectedKey;
                      return (
                        <tr key={key} onClick={() => setSelectedKey(active ? null : key)} aria-selected={active}
                          className={cx("cursor-pointer", active && "bg-surface-raised")}>
                          <Td><Badge tone={meta.tone} className="normal-case tracking-normal"><meta.icon className="size-3" aria-hidden />{ioc.Type}</Badge></Td>
                          <Td className="max-w-[260px] truncate font-mono text-[11px] text-fg" title={ioc.Indicator ?? ""}>
                            <button type="button" className="max-w-full truncate text-left hover:text-accent-cyan" aria-label={`Inspect ${ioc.Indicator}`} onClick={event => { event.stopPropagation(); setSelectedKey(active ? null : key); }}>
                              {ioc.Indicator}
                            </button>
                          </Td>
                          <Td className="max-w-[300px] truncate" title={ioc.Context}>{ioc.Context}</Td>
                          <Td className="whitespace-nowrap">{formatDetected(ioc.Detected)}</Td>
                          <Td className="whitespace-nowrap">{(ioc.article_count ?? 1) > 1 ? `${ioc.article_count} articles` : "1 article"}</Td>
                        </tr>
                      );
                    })}
                  </tbody>
                </Table>
              </div>
            )}
        </Panel>

        <div className="grid gap-5 xl:sticky xl:top-4">
          {selected && <IocDetail ioc={selected} onClose={() => setSelectedKey(null)} />}
          <Panel title="Indicator mix" description={`${iocs.length} indicators · click a type to show or hide it`}>
            {counts.length === 0 ? <p className="text-xs text-fg-muted">No indicators in this window.</p> : (
              <ul className="grid gap-2.5">
                {counts.map(([type, count]) => {
                  const meta = IOC_TYPES[type] ?? UNKNOWN_TYPE;
                  const shown = !hiddenTypes.has(type);
                  return (
                    <li key={type}>
                      <button type="button" aria-pressed={shown} onClick={() => toggleType(type)} className={cx("grid w-full gap-1 text-left transition-opacity", !shown && "opacity-40")}>
                        <span className="flex justify-between text-xs"><span className="inline-flex items-center gap-1.5 text-fg"><meta.icon className="size-3.5 text-fg-muted" aria-hidden />{type}</span><span className="font-mono text-fg-secondary">{count}</span></span>
                        <span className="h-1.5 overflow-hidden rounded-full bg-surface-raised"><span className={cx("block h-full rounded-full", meta.bar)} style={{ width: `${(count / counts[0][1]) * 100}%` }} /></span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </Panel>
        </div>
      </div>
    </div>
  );
}

function IocDetail({ ioc, onClose }: { ioc: Ioc; onClose: () => void }) {
  const meta = IOC_TYPES[ioc.Type] ?? UNKNOWN_TYPE;
  const pivot = ioc.Indicator ? pivotLink(ioc.Type, ioc.Indicator) : null;
  const sources = ioc.sources?.length ? ioc.sources : [{ link: ioc["Source Article"], title: undefined }];
  return (
    <Panel>
      <div className="grid grid-cols-[minmax(0,1fr)] gap-4">
        <div className="flex items-start gap-3">
          <div className="min-w-0 flex-1">
            <Badge tone={meta.tone} className="normal-case tracking-normal"><meta.icon className="size-3" aria-hidden />{ioc.Type}</Badge>
            <p className="mt-2 font-mono text-sm break-all text-fg">{ioc.Indicator}</p>
            <p className="mt-1 inline-flex items-center gap-1 text-[11px] text-fg-muted"><Clock className="size-3" aria-hidden />Detected {formatDetected(ioc.Detected)} CT</p>
          </div>
          <Button size="icon-sm" variant="ghost" icon={X} aria-label="Close indicator" onClick={onClose} />
        </div>
        <p className="text-xs leading-5 text-fg-secondary">{ioc.Context}</p>
        <section>
          <h3 className="mb-1.5 text-[10px] font-semibold tracking-[.12em] text-fg-muted uppercase">Source articles · {sources.length}</h3>
          <ul className="grid max-h-48 gap-1.5 overflow-y-auto">
            {sources.map((source, index) => {
              const link = safeUrl(source.link);
              return (
                <li key={`${source.link}-${index}`} className="text-xs">
                  {link
                    ? <a href={link} target="_blank" rel="noopener noreferrer" className="inline-flex max-w-full items-start gap-1 text-accent-cyan hover:underline"><span className="line-clamp-2">{source.title || link}</span><ExternalLink className="mt-0.5 size-3 shrink-0" aria-hidden /></a>
                    : <span className="text-fg-muted">{source.title || "Unknown source"}</span>}
                </li>
              );
            })}
          </ul>
        </section>
        {pivot && (
          <a href={pivot} target="_blank" rel="noopener noreferrer"
            className="inline-flex w-fit items-center gap-1.5 rounded-sm border border-line px-2.5 py-1.5 text-xs font-medium text-fg hover:bg-surface-raised">
            Investigate in {new URL(pivot).hostname.replace(/^www\./, "")}<ExternalLink className="size-3.5" aria-hidden />
          </a>
        )}
      </div>
    </Panel>
  );
}
