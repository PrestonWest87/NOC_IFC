import { useQuery } from "@tanstack/react-query";
import api from "../utils/api";

export type Health = "ok" | "paused" | "stale" | "unknown";
export type ProcessHealth = { status: Health; state: string | null; updated_at: string | null };
export type ActiveBackup = { kind: "manual" | "scheduled" | "pre-restore" | string; started_at: string | null };
export type SystemStatus = {
  checked_at: string;
  maintenance: boolean;
  database: "ok" | "unavailable";
  worker: ProcessHealth;
  webhook: ProcessHealth;
  backup?: ActiveBackup | null;
};

/** `/system/status`, shared by the status bar and the backup marquee: every 15 s, every 3 s while a backup runs. */
export function useSystemStatus() {
  return useQuery({
    queryKey: ["system-status"],
    queryFn: () => api.get<SystemStatus>("/system/status").then(response => response.data),
    refetchInterval: query => (query.state.data?.backup ? 3_000 : 15_000),
    refetchIntervalInBackground: true,
    retry: false,
  });
}
