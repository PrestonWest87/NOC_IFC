import { useEffect, useState } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { ChevronLeft, ChevronRight, Newspaper, RefreshCw, Search } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Badge, Notice } from "../../components/ui/Badge";
import { EmptyState, SegmentedControl, Skeleton } from "../../components/ui/Data";
import { Input, Select } from "../../components/ui/Form";
import api, { getApiErrorMessage } from "../../utils/api";
import { formatShortInChicago } from "../../utils/timezone";
import { scoreTone } from "../../utils/score";
import { cx } from "../../utils/cx";
import { ArticleDetail } from "./ArticleDetail";
import { useSourceSync } from "./sync";
import { truncate, type Article, type ArticleActions } from "./types";
import { markdownPlainText } from "../../utils/markdown";

const CATEGORIES = [
  "All", "Cyber: Exploits & Vulns", "Cyber: Malware & Threats", "ICS/OT & SCADA", "Cloud & IT Infrastructure",
  "Physical Security & Crime", "Severe Weather & Natural Hazards", "Geopolitics & Policy", "AI & Emerging Tech",
  "Data Breach & Privacy", "General",
];
type Feed = "live" | "pinned" | "low" | "unscored";
const FEEDS: { id: Feed; label: string }[] = [
  { id: "live", label: "Live" }, { id: "pinned", label: "Pinned" },
  { id: "low", label: "Low score" }, { id: "unscored", label: "Unscored" },
];
const PAGE_SIZE: Record<Feed | "search", number> = { live: 20, pinned: 10, low: 10, unscored: 10, search: 20 };

type ArticlePage = { items?: Article[]; total?: number; total_pages?: number; page?: number };

/** Wait for typing to pause before searching. */
function useDebounced<T>(value: T, ms = 350) {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(value), ms);
    return () => clearTimeout(timer);
  }, [value, ms]);
  return debounced;
}

/** RSS triage: feed / category / search filters, a paged article list, and the selected article's detail. */
export function RssTab({ actions, canSync }: { actions: ArticleActions; canSync: boolean }) {
  const [feed, setFeed] = useState<Feed>("live");
  const [category, setCategory] = useState("All");
  const [search, setSearch] = useState("");
  const [minScore, setMinScore] = useState(0);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const term = useDebounced(search.trim());
  const mode = term ? "search" : feed;
  const sync = useSourceSync("/threat/fetch-feeds", "Feed fetch", [["articles"]]);

  // The page belongs to one filter combination, so any filter change starts again at page 1.
  const filters = [mode, category, term, minScore].join("|");
  const [paging, setPaging] = useState({ filters, page: 1 });
  const page = paging.filters === filters ? paging.page : 1;
  const setPage = (next: number) => setPaging({ filters, page: next });

  const query = useQuery({
    queryKey: ["articles", mode, category, term, minScore, page],
    queryFn: () => api.get<ArticlePage>("/threat/articles", {
      params: {
        category: mode,
        page,
        page_size: PAGE_SIZE[mode],
        cat_filter: category !== "All" ? category : undefined,
        search_term: term || undefined,
        min_score: term ? minScore : 0,
      },
    }).then(r => r.data),
    placeholderData: keepPreviousData,
    refetchInterval: 60000,
  });
  const items = query.data?.items ?? [];
  const totalPages = Math.max(1, query.data?.total_pages ?? 1);
  const selected = items.find(item => item.id === selectedId) ?? null;

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <label className="relative w-full sm:w-[340px]">
          <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-muted" aria-hidden />
          <Input type="search" value={search} onChange={e => setSearch(e.target.value)} placeholder="Search titles and summaries" aria-label="Search articles" className="h-9 pr-3 pl-9" />
        </label>
        {term && (
          <label className="flex items-center gap-2 text-[11px] text-fg-secondary">
            Min score
            <Input type="number" min={0} max={100} value={minScore} onChange={e => setMinScore(Math.max(0, Number(e.target.value) || 0))} className="h-9 w-20 px-2" />
          </label>
        )}
        <Select value={category} onChange={e => setCategory(e.target.value)} aria-label="Category" className="h-9 w-full sm:w-56">
          {CATEGORIES.map(option => <option key={option} value={option}>{option === "All" ? "All categories" : option}</option>)}
        </Select>
        {!term && <SegmentedControl label="Feed" options={FEEDS} value={feed} onChange={setFeed} />}
        {canSync && (
          <Button size="sm" icon={RefreshCw} loading={sync.pending} disabled={sync.coolingDown} onClick={sync.run} className="sm:ml-auto">
            {sync.coolingDown ? "Fetched" : "Fetch feeds"}
          </Button>
        )}
      </div>

      <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 xl:grid-cols-[minmax(0,1.25fr)_minmax(380px,.9fr)]">
        <Panel flush
          title={term ? `Search results for “${term}”` : `${FEEDS.find(option => option.id === feed)!.label} articles`}
          description={query.data ? `${query.data.total ?? 0} articles · refreshes every minute` : undefined}
          action={<Pager page={page} totalPages={totalPages} onChange={setPage} />}>
          {query.isLoading ? <div className="p-5"><Skeleton className="h-72" /></div>
            : query.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(query.error, "Articles could not be loaded.")}</Notice></div>
            : items.length === 0 ? <EmptyState icon={Newspaper} title="No articles found" description={term ? "Try a different search or lower the minimum score." : "Nothing matches this feed and category."} />
            : (
              <ul className={cx("divide-y divide-line transition-opacity", query.isPlaceholderData && "opacity-60")}>
                {items.map(article => {
                  const active = article.id === selectedId;
                  const score = article.score;
                  const assessment = article.score_assessment;
                  return (
                    <li key={article.id}>
                      <button type="button" aria-expanded={active} onClick={() => setSelectedId(active ? null : article.id)}
                        className={cx("grid w-full grid-cols-[40px_minmax(0,1fr)] gap-3 px-5 py-3.5 text-left transition-colors hover:bg-surface-raised/60", active && "bg-surface-raised")}>
                        <span className="mt-0.5 flex flex-col items-center gap-1 self-start">
                          <Badge tone={score == null ? "neutral" : scoreTone(score)} className="justify-center font-mono">{score == null ? "—" : Math.round(score)}</Badge>
                          {assessment && <Badge tone={assessment.status === "scored" ? "success" : assessment.status === "uncertain" ? "warning" : "neutral"}>
                            {assessment.status}
                          </Badge>}
                        </span>
                        <span className="min-w-0">
                          <span className="line-clamp-2 text-[13px] font-medium text-fg">{article.title}</span>
                          <span className="mt-1 block text-[11px] text-fg-muted">{article.source} · {article.category} · {formatShortInChicago(article.published_date, "Unknown date")}{article.is_pinned && " · Pinned"}</span>
                          {article.ai_bluf
                            ? <span className="mt-1 line-clamp-2 block text-xs text-accent-green"><span className="font-semibold">BLUF</span> {markdownPlainText(article.ai_bluf)}</span>
                            : article.summary && <span className="mt-1 line-clamp-2 block text-xs text-fg-secondary">{truncate(article.summary)}</span>}
                        </span>
                      </button>
                      {active && <div className="border-t border-line bg-canvas/40 px-5 py-4 xl:hidden"><ArticleDetail article={article} actions={actions} /></div>}
                    </li>
                  );
                })}
              </ul>
            )}
          {totalPages > 1 && <div className="flex justify-end border-t border-line px-5 py-2.5"><Pager page={page} totalPages={totalPages} onChange={setPage} /></div>}
        </Panel>

        <div className="sticky top-4 hidden xl:block">
          <Panel>
            {selected ? <ArticleDetail article={selected} actions={actions} onClose={() => setSelectedId(null)} />
              : <EmptyState icon={Newspaper} title="Select an article" description="Its score breakdown, indicators, and content appear here." />}
          </Panel>
        </div>
      </div>
    </div>
  );
}

function Pager({ page, totalPages, onChange }: { page: number; totalPages: number; onChange: (page: number) => void }) {
  if (totalPages <= 1) return null;
  return (
    <div className="flex items-center gap-1 text-[11px] text-fg-secondary">
      <Button size="icon-sm" variant="ghost" icon={ChevronLeft} aria-label="Previous page" disabled={page <= 1} onClick={() => onChange(page - 1)} />
      <span className="tabular-nums">{page} / {totalPages}</span>
      <Button size="icon-sm" variant="ghost" icon={ChevronRight} aria-label="Next page" disabled={page >= totalPages} onClick={() => onChange(page + 1)} />
    </div>
  );
}
