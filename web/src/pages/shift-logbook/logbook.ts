import { keepPreviousData, useQuery } from "@tanstack/react-query";
import api from "../../utils/api";
import type { Tone } from "../../components/ui/tones";

/** One `/logbook/entries` row. The API returns only entries that are not soft-deleted, newest first. */
export type ShiftLogEntry = {
  id: number;
  analyst: string | null;
  author_role: string | null;
  shift_date: string | null;
  shift_period: string | null;
  content: string | null;
  created_at: string | null;
  is_deleted: boolean;
};

export const SHIFTS = ["Morning", "Afternoon", "Evening"] as const;
/** The server rejects shift-log content longer than this. */
export const MAX_CONTENT = 20_000;

const SHIFT_TONES: Record<string, Tone> = {
  Morning: "warning", Afternoon: "alert", Evening: "violet", "End of Day": "accent", "End of Week": "accent",
};
export const shiftTone = (period: string | null): Tone => SHIFT_TONES[period ?? ""] ?? "neutral";

/** Shift with a calendar date: `YYYY-MM-DD` plus `days`. */
export function addDays(day: string, days: number): string {
  const date = new Date(`${day}T00:00:00Z`);
  date.setUTCDate(date.getUTCDate() + days);
  return date.toISOString().slice(0, 10);
}

/**
 * Entries between two Central calendar dates (inclusive). `role` is honored for administrators only; the server
 * pins everyone else to their own role, and to today without `Tab: Shift Log -> History`.
 */
export function useLogEntries(role: string, from: string, to: string) {
  return useQuery({
    queryKey: ["logbook", role, from, to],
    queryFn: () => api.get<ShiftLogEntry[]>("/logbook/entries", { params: { role_filter: role, start_date: from, end_date: to } }).then(r => r.data),
    placeholderData: keepPreviousData,
    refetchInterval: 30000,
  });
}

export function useLogRoles() {
  return useQuery({
    queryKey: ["logbook-roles"],
    queryFn: () => api.get<{ name: string }[]>("/logbook/roles").then(r => r.data.map(role => role.name)),
    staleTime: 300000,
  });
}
