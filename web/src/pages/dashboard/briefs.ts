import { useQuery } from "@tanstack/react-query";
import api from "../../utils/api";

/** Brief text and timestamps from `/dashboard/briefs`; the server includes only the briefs the user's tab grants allow. */
export type Briefs = {
  rolling_summary?: string | null;
  rolling_summary_time?: string | null;
  global_brief?: string | null;
  global_brief_time?: string | null;
  internal_brief?: string | null;
  internal_brief_time?: string | null;
  unified_brief?: string | null;
  unified_brief_time?: string | null;
};

export const BRIEFS_KEY = ["dashboard-briefs"];

/** Shared brief query (refreshed every two minutes and after a generation completes). */
export function useBriefs() {
  return useQuery({ queryKey: BRIEFS_KEY, queryFn: () => api.get<Briefs>("/dashboard/briefs").then(r => r.data), refetchInterval: 120000 });
}
