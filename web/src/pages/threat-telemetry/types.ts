/** RSS article row from `/threat/articles`. */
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
};

/**
 * Article actions. The endpoints live on the dashboard controller, so each also needs `Global Dashboards`
 * page access and `Tab: Dashboards -> Operational`.
 */
export type ArticleActions = { canPin: boolean; canBoost: boolean; canBluf: boolean };

/** Feed text cut to `max` characters with a trailing "...". */
export const truncate = (text: string, max = 300) => text.length > max ? `${text.slice(0, max).trimEnd()}...` : text;
