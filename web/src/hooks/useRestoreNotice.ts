import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import api from "../utils/api";

export type RestoreNotice = { active: boolean; state?: string; message?: string; percent?: number | null };

const STORAGE_KEY = "noc_restore_notice";
const QUERY_KEY = ["restore-maintenance-notice"];

/**
 * The active database restore, or null. `/restore-status/active` is public and exempt from the restore gate, so it
 * answers while every other API call returns 503. Checked on load, on focus, and when any API call reports
 * `restore_in_progress`; polls every 1.5 s only while a restore is active. The last active notice is kept in
 * localStorage so a reload during brief API downtime still shows it.
 */
export function useRestoreNotice(): RestoreNotice | null {
  const queryClient = useQueryClient();
  const [stored] = useState<RestoreNotice | null>(() => {
    try { return JSON.parse(localStorage.getItem(STORAGE_KEY) || "null"); }
    catch { return null; }
  });
  const { data } = useQuery<RestoreNotice>({
    queryKey: QUERY_KEY,
    queryFn: () => api.get("/restore-status/active").then(response => response.data),
    refetchInterval: query => (query.state.data?.active || (!query.state.data && stored?.active) ? 1500 : false),
    refetchIntervalInBackground: true,
    refetchOnWindowFocus: true,
  });

  useEffect(() => {
    const check = () => queryClient.invalidateQueries({ queryKey: QUERY_KEY });
    window.addEventListener("noc:restore-in-progress", check);
    return () => window.removeEventListener("noc:restore-in-progress", check);
  }, [queryClient]);

  // React Query keeps the last successful response while the API is down, so `data` covers brief outages.
  useEffect(() => {
    if (!data) return;
    if (data.active) localStorage.setItem(STORAGE_KEY, JSON.stringify(data));
    else localStorage.removeItem(STORAGE_KEY);
  }, [data]);

  return data ? (data.active ? data : null) : stored?.active ? stored : null;
}
