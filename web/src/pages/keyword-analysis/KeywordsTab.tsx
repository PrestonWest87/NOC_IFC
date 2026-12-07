import { useDeferredValue, useState } from "react";
import { ArrowDown, ArrowUp, Search, Tags } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Badge, Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton, Table, Td, Th } from "../../components/ui/Data";
import { Input } from "../../components/ui/Form";
import { getApiErrorMessage } from "../../utils/api";
import { cx } from "../../utils/cx";
import { useKeywordStats, weightTone, type KeywordStat, type SortKey } from "./keywordAnalysis";

const COLUMNS: { key: SortKey; label: string; hint: string }[] = [
  { key: "weight", label: "Weight", hint: "Score added when the keyword matches (1-100)" },
  { key: "trigger_count", label: "Matches", hint: "Stored articles that matched the keyword" },
  { key: "avg_score_contribution", label: "Contribution", hint: "Weight × matches: the keyword's total share of article scores" },
];

/** All keywords with weight, matches, and contribution; server-side search and sort; a row opens the keyword dialog. */
export function KeywordsTab({ onOpenKeyword }: { onOpenKeyword: (stat: KeywordStat) => void }) {
  const [search, setSearch] = useState("");
  const [sort, setSort] = useState<{ key: SortKey; order: "asc" | "desc" }>({ key: "trigger_count", order: "desc" });
  const query = useKeywordStats(sort.key, sort.order, useDeferredValue(search.trim()), 500);
  const rows = query.data ?? [];
  const sortBy = (key: SortKey) => setSort(current => ({ key, order: current.key === key && current.order === "desc" ? "asc" : "desc" }));

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <label className="relative w-full sm:w-[300px]">
          <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-muted" aria-hidden />
          <Input type="search" value={search} onChange={event => setSearch(event.target.value)} maxLength={200} placeholder="Search keywords" aria-label="Search keywords" className="pl-9" />
        </label>
        <span className="text-[11px] text-fg-muted sm:ml-auto">{query.data ? `${rows.length} keywords · matches count stored articles` : ""}</span>
      </div>

      <Panel flush>
        {query.isLoading ? <div className="p-5"><Skeleton className="h-80" /></div>
          : query.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(query.error, "Keywords could not be loaded.")}</Notice></div>
          : rows.length === 0 ? <EmptyState icon={Tags} title={search ? "No matching keywords" : "No keywords"} />
          : (
            <Table minWidth={640} className={cx("transition-opacity", query.isPlaceholderData && "opacity-60")}>
              <thead>
                <tr>
                  <Th>Keyword</Th>
                  {COLUMNS.map(column => (
                    <Th key={column.key} className="text-right" aria-sort={sort.key === column.key ? (sort.order === "desc" ? "descending" : "ascending") : "none"}>
                      <button type="button" onClick={() => sortBy(column.key)} title={column.hint}
                        className={cx("inline-flex items-center gap-1 uppercase hover:text-fg", sort.key === column.key && "text-fg")}>
                        {column.label}
                        {sort.key === column.key && (sort.order === "desc" ? <ArrowDown className="size-3" aria-hidden /> : <ArrowUp className="size-3" aria-hidden />)}
                      </button>
                    </Th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rows.map(row => (
                  <tr key={row.id}>
                    <Td>
                      <button type="button" onClick={() => onOpenKeyword(row)} className="text-left font-semibold text-fg hover:text-accent-cyan">{row.word}</button>
                    </Td>
                    <Td className="text-right"><Badge tone={weightTone(row.weight)} className="font-mono">{row.weight}</Badge></Td>
                    <Td className={cx("text-right tabular-nums", row.trigger_count === 0 ? "text-fg-muted" : "font-semibold text-fg")}>{row.trigger_count.toLocaleString()}</Td>
                    <Td className="text-right tabular-nums">{row.avg_score_contribution.toLocaleString()}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
      </Panel>
    </div>
  );
}
