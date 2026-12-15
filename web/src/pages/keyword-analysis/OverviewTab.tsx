import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Panel } from "../../components/ui/PageShell";
import { Notice } from "../../components/ui/Badge";
import { Skeleton, Stat } from "../../components/ui/Data";
import { getApiErrorMessage } from "../../utils/api";
import { BarList } from "./BarList";
import { rangeLabel, useCategoryDistribution, useKeywordStats, useOverview, useScoreDistribution, type ScoreBucket } from "./keywordAnalysis";

const pct = (part: number, whole: number) => whole ? `${Math.round((part / whole) * 100)}%` : "—";

/** Keyword coverage figures, the article score histogram, and the leading categories and keywords. */
export function OverviewTab({ days, onOpenCategory, onOpenKeyword }: { days: number; onOpenCategory: (category: string) => void; onOpenKeyword: (word: string) => void }) {
  const overview = useOverview();
  const scores = useScoreDistribution(days);
  const categories = useCategoryDistribution(days);
  const keywords = useKeywordStats("trigger_count", "desc", "", 10);
  const o = overview.data;
  const dash = !o;

  const figures = [
    { label: "Keywords", value: o?.total_keywords, hint: o && `weights ${o.min_weight}–${o.max_weight}, average ${o.avg_weight}` },
    { label: "In use", value: o?.keywords_used, hint: o && `${pct(o.keywords_used, o.total_keywords)} of keywords matched an article` },
    { label: "Unused", value: o?.keywords_unused, hint: "No stored article matches them", tone: o?.keywords_unused ? "warning" as const : "neutral" as const },
    { label: "Articles stored", value: o?.total_articles, hint: "Scores under 50 kept 3 days, others 30" },
    { label: "Matched articles", value: o?.articles_with_keywords, hint: o && `${pct(o.articles_with_keywords, o.total_articles)} contain a keyword` },
  ];

  return (
    <div className="grid gap-5">
      {overview.isError && <Notice tone="danger">{getApiErrorMessage(overview.error, "The overview could not be loaded.")}</Notice>}
      <section aria-label="Keyword coverage" className="grid grid-cols-2 gap-px border border-line bg-line md:grid-cols-3 xl:grid-cols-5">
        {figures.map(figure => (
          <div key={figure.label} className="bg-card px-5 py-4">
            <Stat label={figure.label} value={dash ? "—" : (figure.value ?? 0).toLocaleString()} hint={dash ? undefined : figure.hint} tone={figure.tone} />
          </div>
        ))}
      </section>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
        <Panel title="Article scores" description={`Threat-score distribution across ${rangeLabel(days)}`}>
          {scores.isLoading ? <Skeleton className="h-64" />
            : scores.isError ? <Notice tone="danger">{getApiErrorMessage(scores.error)}</Notice>
            : <ScoreHistogram buckets={scores.data ?? []} />}
        </Panel>
        <Panel title="Categories" description={`Articles per category across ${rangeLabel(days)} · select one for details`}>
          {categories.isLoading ? <Skeleton className="h-64" />
            : categories.isError ? <Notice tone="danger">{getApiErrorMessage(categories.error)}</Notice>
            : <BarList label="Articles per category" onSelect={onOpenCategory}
                rows={(categories.data ?? []).slice(0, 8).map(row => ({ key: row.category, label: row.category, value: row.count, display: `${row.count.toLocaleString()} · ${row.percent}%` }))} />}
        </Panel>
      </div>

      <Panel title="Most-matched keywords" description="Stored articles matching each keyword · select one for its articles">
        {keywords.isLoading ? <Skeleton className="h-64" />
          : keywords.isError ? <Notice tone="danger">{getApiErrorMessage(keywords.error)}</Notice>
          : (
            // Two columns on wide screens instead of one narrow list beside empty space.
            <div className="lg:[&>ul]:grid-cols-2 lg:[&>ul]:gap-x-8 3xl:[&>ul]:grid-cols-3">
              <BarList label="Most-matched keywords" onSelect={onOpenKeyword} empty="No keyword has matched a stored article."
                rows={(keywords.data ?? []).filter(row => row.trigger_count > 0).map(row => ({ key: row.word, label: row.word, value: row.trigger_count, detail: `Weight ${row.weight}` }))} />
            </div>
          )}
      </Panel>
    </div>
  );
}

/** Article counts per 10-point score bucket: one hue, rounded data ends, a zero baseline, and a hover readout. */
function ScoreHistogram({ buckets }: { buckets: ScoreBucket[] }) {
  if (buckets.every(bucket => bucket.count === 0)) return <p className="py-10 text-center text-xs text-fg-muted">No articles in this range.</p>;
  return (
    <ResponsiveContainer width="100%" height={260}>
      <BarChart data={buckets} margin={{ top: 8, right: 8, bottom: 0, left: -16 }} barCategoryGap={2}>
        <CartesianGrid stroke="var(--border-primary)" strokeDasharray="3 4" vertical={false} />
        <XAxis dataKey="bucket" tick={{ fontSize: 11, fill: "var(--text-muted)" }} tickLine={false} axisLine={{ stroke: "var(--border-primary)" }} />
        <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "var(--text-muted)" }} tickLine={false} axisLine={false} width={44} />
        <Tooltip cursor={{ fill: "var(--bg-tertiary)", opacity: 0.4 }} isAnimationActive={false}
          content={({ active, payload }) => {
            const bucket = active ? payload?.[0]?.payload as ScoreBucket | undefined : undefined;
            return bucket ? (
              <div className="rounded-sm border border-line bg-card px-2.5 py-1.5 text-[11px] text-fg-secondary shadow-md">
                <p className="font-semibold text-fg">Score {bucket.bucket}</p>
                <p><span className="font-semibold text-fg tabular-nums">{bucket.count}</span> articles{bucket.top_category ? ` · mostly ${bucket.top_category}` : ""}</p>
              </div>
            ) : null;
          }} />
        <Bar dataKey="count" name="Articles" fill="var(--accent-cyan)" radius={[4, 4, 0, 0]} isAnimationActive={false} />
      </BarChart>
    </ResponsiveContainer>
  );
}
