import { useDeferredValue, useState } from "react";
import { Search } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Notice } from "../../components/ui/Badge";
import { SegmentedControl, Skeleton } from "../../components/ui/Data";
import { Input } from "../../components/ui/Form";
import { getApiErrorMessage } from "../../utils/api";
import { cx } from "../../utils/cx";
import { TrendChart } from "../dashboard/TrendChart";
import { bucketLabel, rangeLabel, useTimeline } from "./keywordAnalysis";

const INTERVALS = [{ id: "day", label: "Day" }, { id: "week", label: "Week" }] as const;

/**
 * Article volume over time, optionally for one keyword. Counts share one chart; the match rate (a percentage) and
 * the average score (a 0-100 score) get their own charts rather than a second y-axis.
 */
export function TimelineTab({ days }: { days: number }) {
  const [keyword, setKeyword] = useState("");
  const [interval, setInterval] = useState<"day" | "week">("day");
  const filter = useDeferredValue(keyword.trim());
  const query = useTimeline(days, filter, interval);
  const points = (query.data ?? []).map(point => ({
    when: bucketLabel(point.date), total: point.total_articles, matched: point.matched_articles, rate: point.match_rate, score: point.avg_score,
  }));
  const matchedName = filter ? `Matching “${filter}”` : "With any keyword";

  return (
    <div className="grid gap-5">
      <div className="flex flex-wrap items-center gap-3">
        <label className="relative w-full sm:w-[280px]">
          <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-muted" aria-hidden />
          <Input type="search" value={keyword} onChange={event => setKeyword(event.target.value)} maxLength={200} placeholder="Filter by keyword (optional)" aria-label="Filter by keyword" className="pl-9" />
        </label>
        <SegmentedControl label="Interval" options={INTERVALS} value={interval} onChange={setInterval} />
        <span className="text-[11px] text-fg-muted sm:ml-auto">Across {rangeLabel(days)} · days are UTC</span>
      </div>

      {query.isError && <Notice tone="danger">{getApiErrorMessage(query.error, "The timeline could not be loaded.")}</Notice>}
      {query.isLoading ? <Skeleton className="h-96" /> : points.length < 2 ? (
        <Panel><p className="py-10 text-center text-xs text-fg-muted">Not enough {interval === "day" ? "days" : "weeks"} with articles to draw a trend.</p></Panel>
      ) : (
        <div className={cx("grid gap-5 transition-opacity", query.isPlaceholderData && "opacity-60")}>
          <Panel title="Article volume" description={`All stored articles and those ${filter ? `matching “${filter}”` : "matching any keyword"}, per ${interval}`}>
            <TrendChart data={points} xKey="when" height={280} series={[
              { key: "total", name: "All articles", color: "var(--text-muted)" },
              { key: "matched", name: matchedName, color: "var(--accent-cyan)" },
            ]} />
          </Panel>
          <div className="grid gap-5 lg:grid-cols-2">
            <Panel title="Match rate" description={`Percent of articles ${filter ? `matching “${filter}”` : "with a keyword"}`}>
              <TrendChart data={points} xKey="when" height={200} series={[{ key: "rate", name: "Match rate %", color: "var(--accent-cyan)" }]} />
            </Panel>
            <Panel title="Average score" description="Mean threat score of all articles">
              <TrendChart data={points} xKey="when" height={200} series={[{ key: "score", name: "Average score", color: "var(--accent-cyan)" }]} />
            </Panel>
          </div>
        </div>
      )}
    </div>
  );
}
