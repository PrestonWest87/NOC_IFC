import { keepPreviousData, useQuery } from "@tanstack/react-query";
import api from "../../utils/api";
import type { Tone } from "../../components/ui/tones";

export type Overview = {
  total_keywords: number; total_articles: number; avg_weight: number; max_weight: number; min_weight: number;
  keywords_used: number; keywords_unused: number; articles_with_keywords: number; articles_without_keywords: number;
};
/** `trigger_count` counts stored articles whose matched keywords include the word (retention: scores under 50 for 3 days, others 7 days, pinned longer). */
export type KeywordStat = { id: number; word: string; weight: number; trigger_count: number; avg_score_contribution: number };
export type CategoryShare = { category: string; count: number; avg_score: number; percent: number };
/** `date` is a UTC day (`YYYY-MM-DD`) or a week (`YYYY-Www`). */
export type TimelinePoint = { date: string; total_articles: number; matched_articles: number; match_rate: number; avg_score: number };
export type MatchedArticle = { id: number; title: string | null; source: string | null; category?: string | null; score: number | null; published_date: string | null; keywords_found: string[] };
export type ScoreBucket = { bucket: string; count: number; top_category: string };
/** Rows carry `category`, `total`, and one count per keyword. */
export type CategoryMatrix = { categories: string[]; keywords: string[]; matrix: (Record<string, string | number | null> & { category: string; total: number })[] };
export type CategoryDetails = {
  category: string; total_articles: number; avg_score: number;
  top_keywords: { word: string; count: number }[]; top_sources: { source: string; count: number }[]; recent_articles: MatchedArticle[];
};
export type SortKey = "trigger_count" | "weight" | "avg_score_contribution";

export const RANGES = [
  // Unpinned articles are kept 7 days (under-50 scores 3), so longer ranges would only add pinned articles; "All" covers those.
  { id: "1", label: "24h" }, { id: "3", label: "3d" }, { id: "7", label: "7d" }, { id: "0", label: "All" },
] as const;
export type RangeId = typeof RANGES[number]["id"];
export const rangeLabel = (days: number) => days === 0 ? "all stored articles" : days === 1 ? "the last 24 hours" : `the last ${days} days`;

const get = <T,>(path: string, params?: Record<string, string | number>) => api.get<T>(`/keyword-analysis/${path}`, { params }).then(r => r.data);

export const useOverview = () => useQuery({ queryKey: ["kw-overview"], queryFn: () => get<Overview>("overview"), refetchInterval: 60000 });

export const useKeywordStats = (sortBy: SortKey, order: "asc" | "desc", search: string, limit = 100) => useQuery({
  queryKey: ["kw-stats", sortBy, order, search, limit],
  queryFn: () => get<KeywordStat[]>("keyword-stats", { sort_by: sortBy, order, search, limit }),
  placeholderData: keepPreviousData,
});

export const useCategoryDistribution = (days: number) => useQuery({
  queryKey: ["kw-cat-dist", days], queryFn: () => get<CategoryShare[]>("category-distribution", { days }), placeholderData: keepPreviousData,
});

export const useScoreDistribution = (days: number) => useQuery({
  queryKey: ["kw-score-dist", days], queryFn: () => get<ScoreBucket[]>("score-distribution", { days, bucket_size: 10 }), placeholderData: keepPreviousData,
});

export const useTimeline = (days: number, keyword: string, interval: "day" | "week") => useQuery({
  queryKey: ["kw-timeline", days, keyword, interval],
  queryFn: () => get<TimelinePoint[]>("timeline", { days, keyword, interval }),
  placeholderData: keepPreviousData,
});

export const useKeywordArticles = (keyword: string | null) => useQuery({
  queryKey: ["kw-articles", keyword], queryFn: () => get<MatchedArticle[]>("keyword-articles", { keyword: keyword!, limit: 30 }), enabled: Boolean(keyword),
});

export const useCategoryMatrix = () => useQuery({ queryKey: ["kw-matrix"], queryFn: () => get<CategoryMatrix>("category-keyword-matrix", { top_n: 20 }) });

export const useCategoryDetails = (category: string | null, days: number) => useQuery({
  queryKey: ["kw-cat-detail", category, days], queryFn: () => get<CategoryDetails>("category-details", { category: category!, days }),
  enabled: Boolean(category), placeholderData: keepPreviousData,
});

/** Keyword weight band (1-100): 70+ high, 40+ medium. */
export const weightTone = (weight: number): Tone => weight >= 70 ? "danger" : weight >= 40 ? "warning" : "neutral";

/** "Dec 3" for a UTC day key, "Wk 48" for a week key. */
export function bucketLabel(key: string): string {
  const week = /^\d{4}-W(\d{2})$/.exec(key);
  if (week) return `Wk ${Number(week[1])}`;
  const day = new Date(`${key}T12:00:00Z`);
  return Number.isNaN(day.getTime()) ? key : day.toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" });
}
