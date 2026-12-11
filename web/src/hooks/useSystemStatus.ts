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
  /** null while the database is unavailable. */
  ai_enabled?: boolean | null;
  email_enabled?: boolean | null;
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

export const AI_OFF = "AI is off. An administrator can turn it on in Administration → AI & integrations.";
export const EMAIL_OFF = "Outbound email (SMTP) is off. An administrator can turn it on in Administration → AI & integrations.";

/** Whether AI and outbound email are switched on. Unknown counts as on, so a status hiccup never blocks an action. */
export function useIntegrations() {
  const status = useSystemStatus().data;
  return { ai: status?.ai_enabled !== false, email: status?.email_enabled !== false };
}
