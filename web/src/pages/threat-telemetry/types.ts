/** RSS article row from `/threat/articles`. */
export type ArticleScoreFactor = {
  name: string;
  value?: number | null;
  effect: "increases" | "decreases" | "neutral" | "unknown";
  reason: string;
  evidence: string[];
};

export type ArticleScoreAssessment = {
  automated_score?: number | null;
  manual_score_boost: number;
  legacy_score?: number | null;
  priority_band?: "low" | "watch" | "high" | "critical" | null;
  status: "legacy" | "scored" | "uncertain" | "unscored";
  confidence: "high" | "medium" | "low" | "unknown";
  source_quality: "unknown" | "low" | "medium" | "high";
  method_version?: number | null;
  assessed_at?: string | null;
  factors: ArticleScoreFactor[];
};

export type Article = {
  id: number;
  title?: string;
  link?: string;
  summary?: string | null;
  published_date?: string | null;
  source?: string;
  score?: number | null;
  category?: string;
  full_content?: string | null;
  ai_bluf?: string | null;
  is_pinned?: boolean;
  is_bubbled?: boolean;
  score_assessment?: ArticleScoreAssessment;
};

/**
 * Article actions. The endpoints live on the dashboard controller, so each also needs `Global Dashboards`
 * page access and `Tab: Dashboards -> Operational`.
 */
export type ArticleActions = { canPin: boolean; canBoost: boolean; canBluf: boolean };

/** Feed text cut to `max` characters with a trailing "...". */
export const truncate = (text: string, max = 300) => text.length > max ? `${text.slice(0, max).trimEnd()}...` : text;
