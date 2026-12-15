import { useMutation, useQueryClient } from "@tanstack/react-query";
import { FolderTree, RefreshCw } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { ConfirmButton } from "../../components/ui/ConfirmButton";
import { Badge, Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton, Stat } from "../../components/ui/Data";
import api, { getApiErrorMessage } from "../../utils/api";
import { scoreTone } from "../../utils/score";
import { formatDateInChicago } from "../../utils/timezone";
import { toast } from "../../utils/toast";
import { BarList } from "./BarList";
import { rangeLabel, useCategoryDetails, useCategoryDistribution } from "./keywordAnalysis";

/** Categories ranked by article count beside the selected category's keywords, sources, and recent articles. */
export function CategoriesTab({ days, selected, onSelect, canRecategorize }: {
  days: number; selected: string | null; onSelect: (category: string) => void; canRecategorize: boolean;
}) {
  const queryClient = useQueryClient();
  const distribution = useCategoryDistribution(days);
  const categories = distribution.data ?? [];
  const active = selected && categories.some(row => row.category === selected) ? selected : categories[0]?.category ?? null;
  const details = useCategoryDetails(active, days);

  const recategorize = useMutation({
    mutationFn: () => api.post<{ status: string; total: number; changed: number }>("/keyword-analysis/recategorize").then(r => r.data),
    onSuccess: data => {
      toast({ tone: "success", title: "Articles recategorized", message: `${data.changed.toLocaleString()} of ${data.total.toLocaleString()} articles changed category.` });
      ["kw-cat-dist", "kw-cat-detail", "kw-matrix", "kw-score-dist"].forEach(key => queryClient.invalidateQueries({ queryKey: [key] }));
    },
    onError: error => toast({ tone: "danger", title: "Recategorization failed", message: getApiErrorMessage(error) }),
  });

  return (
    <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 lg:grid-cols-[minmax(300px,.8fr)_minmax(0,1.2fr)]">
      <Panel title="Categories" description={`Articles across ${rangeLabel(days)}`}
        action={canRecategorize && (
          <ConfirmButton size="sm" variant="ghost" icon={RefreshCw} loading={recategorize.isPending} confirmLabel="Recategorize"
            confirmTitle="Recategorize every stored article?" confirmDescription="Each article's category is recalculated from the current category rules. This processes every stored article in batches and can take a while."
            onConfirm={() => recategorize.mutate()}>
            Recategorize
          </ConfirmButton>
        )}>
        {distribution.isLoading ? <Skeleton className="h-80" />
          : distribution.isError ? <Notice tone="danger">{getApiErrorMessage(distribution.error, "Categories could not be loaded.")}</Notice>
          : <BarList label="Articles per category" selected={active} onSelect={onSelect} empty="No articles in this range."
              rows={categories.map(row => ({ key: row.category, label: row.category, value: row.count, display: `${row.count.toLocaleString()} · ${row.percent}%`, detail: `Average score ${row.avg_score}` }))} />}
      </Panel>

      {active ? (
        <Panel title={active} description={`Across ${rangeLabel(days)}`}>
          {details.isLoading ? <Skeleton className="h-80" />
            : details.isError ? <Notice tone="danger">{getApiErrorMessage(details.error)}</Notice>
            : details.data && (
              <div className="grid gap-5">
                <div className="flex gap-8">
                  <Stat label="Articles" value={details.data.total_articles.toLocaleString()} />
                  <Stat label="Average score" value={details.data.avg_score} tone={scoreTone(details.data.avg_score)} />
                </div>
                <div className="grid gap-5 md:grid-cols-2">
                  <section aria-label="Top keywords">
                    <h3 className="mb-1 px-3 text-[10px] font-semibold tracking-[.1em] text-fg-muted uppercase">Top keywords</h3>
                    <BarList label="Top keywords" empty="No keyword matches." rows={details.data.top_keywords.map(row => ({ key: row.word, label: row.word, value: row.count }))} />
                  </section>
                  <section aria-label="Top sources">
                    <h3 className="mb-1 px-3 text-[10px] font-semibold tracking-[.1em] text-fg-muted uppercase">Top sources</h3>
                    <BarList label="Top sources" empty="No sources." rows={details.data.top_sources.map(row => ({ key: row.source, label: row.source, value: row.count }))} />
                  </section>
                </div>
                {details.data.recent_articles.length > 0 && (
                  <section aria-label="Recent articles">
                    <h3 className="mb-2 text-[10px] font-semibold tracking-[.1em] text-fg-muted uppercase">Recent articles</h3>
                    <ul className="divide-y divide-line border-y border-line">
                      {details.data.recent_articles.map(article => (
                        <li key={article.id} className="flex items-start gap-3 py-2.5">
                          <Badge tone={scoreTone(article.score ?? 0)} className="mt-0.5 shrink-0 font-mono">{Math.round(article.score ?? 0)}</Badge>
                          <div className="min-w-0">
                            <p className="text-xs font-medium text-fg">{article.title || "Untitled"}</p>
                            <p className="mt-0.5 text-[11px] text-fg-muted">{[article.source, formatDateInChicago(article.published_date, ""), article.keywords_found.slice(0, 4).join(", ")].filter(Boolean).join(" · ")}</p>
                          </div>
                        </li>
                      ))}
                    </ul>
                  </section>
                )}
              </div>
            )}
        </Panel>
      ) : !distribution.isLoading && <Panel><EmptyState icon={FolderTree} title="No categories" description="No articles were stored in this range." /></Panel>}
    </div>
  );
}
