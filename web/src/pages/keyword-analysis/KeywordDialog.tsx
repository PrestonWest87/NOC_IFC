import { Badge, Notice } from "../../components/ui/Badge";
import { Dialog } from "../../components/ui/Dialog";
import { EmptyState, Skeleton } from "../../components/ui/Data";
import { getApiErrorMessage } from "../../utils/api";
import { scoreTone } from "../../utils/score";
import { formatDateInChicago } from "../../utils/timezone";
import { TrendChart } from "../dashboard/TrendChart";
import { bucketLabel, useKeywordArticles, useTimeline, weightTone, type KeywordStat } from "./keywordAnalysis";

/** One keyword: weight and match count, a daily trend of matching articles over the 7-day article retention, and the latest matches. */
export function KeywordDialog({ word, stat, onClose }: { word: string | null; stat?: KeywordStat; onClose: () => void }) {
  const trend = useTimeline(7, word ?? "", "day");
  const articles = useKeywordArticles(word);
  const points = word ? (trend.data ?? []).map(point => ({ day: bucketLabel(point.date), matched: point.matched_articles })) : [];

  return (
    <Dialog open={word !== null} onClose={onClose} size="lg" title={word ?? ""}
      description={stat && <span className="inline-flex flex-wrap items-center gap-2">Weight <Badge tone={weightTone(stat.weight)}>{stat.weight}</Badge> · {stat.trigger_count.toLocaleString()} stored articles match</span>}>
      <div className="grid gap-5">
        <section aria-label="Matching articles per day">
          <h3 className="mb-2 text-[10px] font-semibold tracking-[.1em] text-fg-muted uppercase">Matching articles per day · last 7 days</h3>
          {trend.isLoading ? <Skeleton className="h-40" />
            : trend.isError ? <Notice tone="danger">{getApiErrorMessage(trend.error)}</Notice>
            : points.length < 2 ? <p className="text-xs text-fg-muted">Not enough days with articles to draw a trend.</p>
            : <TrendChart data={points} xKey="day" series={[{ key: "matched", name: "Matching articles", color: "var(--accent-cyan)" }]} height={160} />}
        </section>

        <section aria-label="Latest matching articles">
          <h3 className="mb-2 text-[10px] font-semibold tracking-[.1em] text-fg-muted uppercase">Latest matches</h3>
          {articles.isLoading ? <Skeleton className="h-40" />
            : articles.isError ? <Notice tone="danger">{getApiErrorMessage(articles.error)}</Notice>
            : !articles.data?.length ? <EmptyState title="No stored article matches this keyword" />
            : (
              <ul className="divide-y divide-line border-y border-line">
                {articles.data.map(article => (
                  <li key={article.id} className="flex items-start gap-3 py-2.5">
                    <Badge tone={scoreTone(article.score ?? 0)} className="mt-0.5 shrink-0 font-mono">{Math.round(article.score ?? 0)}</Badge>
                    <div className="min-w-0">
                      <p className="text-xs font-medium text-fg">{article.title || "Untitled"}</p>
                      <p className="mt-0.5 text-[11px] text-fg-muted">{[article.source, article.category, formatDateInChicago(article.published_date, "")].filter(Boolean).join(" · ")}</p>
                    </div>
                  </li>
                ))}
              </ul>
            )}
        </section>
      </div>
    </Dialog>
  );
}
