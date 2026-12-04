import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import axios from "axios";
import { Wrench } from "lucide-react";
import api from "../utils/api";
import { useAppStore } from "../store/useAppStore";
import { cx } from "../utils/cx";
import { Tooltip } from "./ui/Tooltip";

type Health = "ok" | "paused" | "stale" | "unknown";
type ProcessHealth = { status: Health; state: string | null; updated_at: string | null };
type SystemStatus = {
  checked_at: string;
  maintenance: boolean;
  database: "ok" | "unavailable";
  worker: ProcessHealth;
  webhook: ProcessHealth;
};
type Level = "ok" | "warn" | "down" | "unknown";
type Tick = { key: string; label: string; level: Level; detail: string };

const POLL_MS = 15_000;
const LEVEL_DOT: Record<Level, string> = { ok: "bg-accent-green", warn: "bg-accent-yellow", down: "bg-accent-red", unknown: "bg-fg-muted" };
const LEVEL_WORD: Record<Level, string> = { ok: "OK", warn: "Degraded", down: "Down", unknown: "Unknown" };

/** Seconds between the server's check and a process heartbeat (both server clocks, so browser clock skew does not matter). */
function heartbeatAge(status: SystemStatus, process: ProcessHealth) {
  if (!process.updated_at) return null;
  return Math.max(0, Math.round((Date.parse(status.checked_at) - Date.parse(process.updated_at)) / 1000));
}

function processTick(key: string, label: string, status: SystemStatus | undefined, apiUp: boolean, process?: ProcessHealth): Tick {
  if (!apiUp || !status || !process) return { key, label, level: "unknown", detail: `${label}: status unavailable while the API is unreachable` };
  const age = heartbeatAge(status, process);
  if (process.status === "unknown" || age === null) return { key, label, level: "unknown", detail: `${label}: not reporting — no heartbeat recorded` };
  if (process.status === "stale") return { key, label, level: "down", detail: `${label}: not responding · last heartbeat ${age}s ago` };
  const level: Level = process.status === "ok" ? "ok" : "warn";
  return { key, label, level, detail: `${label}: ${process.state ?? process.status} · heartbeat ${age}s ago` };
}

/**
 * Platform health ticks for the status bar: API reachability, database readiness, worker and webhook heartbeats,
 * and (for AIOps users) the live WebSocket feed. Polls `/system/status` every 15 seconds.
 */
export function SystemStatusTicks({ showLiveFeed }: { showLiveFeed: boolean }) {
  const connected = useAppStore(state => state.connected);
  const query = useQuery({
    queryKey: ["system-status"],
    queryFn: () => api.get<SystemStatus>("/system/status").then(response => response.data),
    refetchInterval: POLL_MS,
    refetchIntervalInBackground: true,
    retry: false,
  });

  // An HTTP response other than a 5xx means the API answered; a network error or 5xx means it did not.
  // During a database restore the API answers 503 `restore_in_progress`: that is maintenance, not an outage.
  const error = query.error;
  const restoring = axios.isAxiosError(error) && error.response?.data?.detail?.code === "restore_in_progress";
  const apiUp = !error || restoring || (axios.isAxiosError(error) && !!error.response && error.response.status < 500);
  const status = query.isError ? undefined : query.data;
  const maintenance = restoring || Boolean(status?.maintenance);
  const checking = query.isPending;

  const ticks: Tick[] = [
    {
      key: "api",
      label: "API",
      level: checking ? "unknown" : apiUp ? "ok" : "down",
      detail: checking ? "API: checking" : restoring ? "API: paused for a database restore" : apiUp ? "API: reachable" : "API: unreachable — retrying every 15 seconds",
    },
    {
      key: "database",
      label: "Database",
      level: !apiUp || !status ? "unknown" : status.database === "ok" ? "ok" : "down",
      detail: !apiUp || !status ? "Database: status unavailable" : status.database === "ok" ? "Database: ready" : "Database: unavailable",
    },
    processTick("worker", "Worker", status, apiUp, status?.worker),
    processTick("webhook", "Webhook", status, apiUp, status?.webhook),
  ];
  if (showLiveFeed) {
    ticks.push({ key: "feed", label: "Live feed", level: connected ? "ok" : "warn", detail: connected ? "Live feed: connected" : "Live feed: reconnecting" });
  }

  return (
    <div role="group" aria-label="System status" className="flex items-center gap-1 sm:gap-3">
      {maintenance && (
        <span className="inline-flex items-center gap-1.5 rounded-sm bg-accent-yellow/15 px-2 py-1 text-[11px] font-semibold text-accent-yellow">
          <Wrench className="size-3.5" aria-hidden />
          <span className="hidden sm:inline">Maintenance</span>
        </span>
      )}
      {ticks.map(tick => (
        <Tooltip key={tick.key} content={tick.detail}>
          <span tabIndex={0} aria-label={`${tick.label}: ${LEVEL_WORD[tick.level]}`}
            className="inline-flex cursor-default items-center gap-1.5 rounded-sm px-1 py-1 text-[11px] font-medium text-fg-secondary outline-offset-2">
            <span className="relative flex size-2" aria-hidden>
              {tick.level === "down" && <span className={cx("absolute inset-0 animate-ping rounded-full opacity-70", LEVEL_DOT[tick.level])} />}
              <span className={cx("relative size-2 rounded-full transition-colors duration-500", LEVEL_DOT[tick.level])} />
            </span>
            <span className="hidden xl:inline" aria-hidden>{tick.label}</span>
          </span>
        </Tooltip>
      ))}
    </div>
  );
}

const clockFormat = new Intl.DateTimeFormat("en-US", {
  timeZone: "America/Chicago", hour: "numeric", minute: "2-digit", second: "2-digit", timeZoneName: "short",
});
const dateFormat = new Intl.DateTimeFormat("en-US", { timeZone: "America/Chicago", weekday: "short", month: "short", day: "numeric" });

/** Split "8:25:07 PM CST" into the digits, AM/PM, and zone so each can be styled. */
function clockParts(now: Date) {
  const parts = clockFormat.formatToParts(now);
  const value = (type: Intl.DateTimeFormatPartTypes) => parts.find(part => part.type === type)?.value ?? "";
  return { digits: `${value("hour")}:${value("minute")}:${value("second")}`, period: value("dayPeriod"), zone: value("timeZoneName") || "CT" };
}

/**
 * Central Time clock with seconds, on one baseline: monospace digits (so the width never shifts), small AM/PM,
 * then zone and date. Isolated so its one-second tick re-renders nothing else.
 */
export function CentralClock() {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const timer = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);
  const { digits, period, zone } = clockParts(now);
  return (
    <time dateTime={now.toISOString()} className="flex items-baseline gap-1.5 leading-none whitespace-nowrap">
      <span className="font-mono text-sm font-semibold text-fg tabular-nums sm:text-base 3xl:text-lg">{digits}</span>
      <span className="text-[11px] font-semibold text-fg-secondary">{period}</span>
      <span className="ml-1 text-[11px] text-fg-muted">
        {zone}<span className="hidden sm:inline"> · {dateFormat.format(now)}</span>
      </span>
    </time>
  );
}
