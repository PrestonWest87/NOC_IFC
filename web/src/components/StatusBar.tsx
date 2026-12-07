import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import axios from "axios";
import { Wrench } from "lucide-react";
import { useSystemStatus, type ProcessHealth, type SystemStatus } from "../hooks/useSystemStatus";
import { useAppStore } from "../store/useAppStore";
import { cx } from "../utils/cx";
import { Tooltip } from "./ui/Tooltip";
import { activeIncidents, useActiveCloudOutages } from "../pages/threat-telemetry/cloud";

type Level = "ok" | "warn" | "down" | "unknown";
type Tick = { key: string; label: string; level: Level; detail: string };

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
 * Status bar health: cloud availability (for users who can see Cloud services) and one Services metric that rolls up
 * API reachability, database readiness, worker and webhook heartbeats, and (for AIOps users) the live WebSocket
 * feed, each listed on hover. Polls `/system/status` every 15 seconds.
 */
export function SystemStatusTicks({ showLiveFeed, showCloud }: { showLiveFeed: boolean; showCloud: boolean }) {
  const connected = useAppStore(state => state.connected);
  const query = useSystemStatus();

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
      {showCloud && <CloudMetric />}
      <Metric label="Services" level={worst(ticks.map(tick => tick.level))}
        value={checking ? "" : `${ticks.filter(tick => tick.level === "ok").length}/${ticks.length}`}
        detail={ticks.map(tick => ({ level: tick.level, text: tick.detail }))} />
    </div>
  );
}

/** Down beats degraded beats unknown beats OK. */
function worst(levels: Level[]): Level {
  return (["down", "warn", "unknown"] as const).find(level => levels.includes(level)) ?? "ok";
}

function Dot({ level }: { level: Level }) {
  return (
    <span className="relative flex size-2 shrink-0" aria-hidden>
      {level === "down" && <span className={cx("absolute inset-0 animate-ping rounded-full opacity-70", LEVEL_DOT[level])} />}
      <span className={cx("relative size-2 rounded-full transition-colors duration-500", LEVEL_DOT[level])} />
    </span>
  );
}

/**
 * One status-bar metric: a dot for the overall level, a label, and a short value. Hovering or focusing it lists
 * each part with its own level. The accessible name carries the same details, since the tooltip is hidden from
 * assistive technology.
 */
function Metric({ label, level, value, detail, onClick }: {
  label: string; level: Level; value: string; detail: { level: Level; text: string }[]; onClick?: () => void;
}) {
  const name = `${label}: ${LEVEL_WORD[level]}${value ? ` (${value})` : ""}. ${detail.map(line => line.text).join(". ")}`;
  const className = "inline-flex items-center gap-1.5 rounded-sm px-1.5 py-1 text-[11px] font-medium text-fg-secondary outline-offset-2";
  const body = <>
    <Dot level={level} />
    <span className="hidden sm:inline">{label}</span>
    {value && <span className="font-mono text-fg tabular-nums">{value}</span>}
  </>;
  return (
    <Tooltip wide content={
      <span className="grid gap-1 py-0.5">
        {detail.map((line, index) => <span key={index} className="flex items-start gap-2"><span className="mt-1"><Dot level={line.level} /></span>{line.text}</span>)}
        {onClick && <span className="mt-0.5 text-fg-muted">Select to open</span>}
      </span>
    }>
      {onClick
        ? <button type="button" aria-label={name} onClick={onClick} className={cx(className, "cursor-pointer hover:bg-surface-raised")}>{body}</button>
        : <span tabIndex={0} aria-label={name} className={cx(className, "cursor-default")}>{body}</span>}
    </Tooltip>
  );
}

/**
 * Cloud availability: active provider incidents, counted the same way as the Cloud services tab (which it opens).
 * Shown only with the Threat Telemetry page and Cloud services tab grants, which the endpoint requires.
 */
function CloudMetric() {
  const navigate = useNavigate();
  const query = useActiveCloudOutages();
  const active = activeIncidents(query.data);
  const providers = [...new Set(active.map(outage => outage.provider || "Unknown provider"))].sort();
  const level: Level = query.isPending || query.isError ? "unknown" : active.length ? "warn" : "ok";
  const detail = query.isPending ? [{ level, text: "Cloud: checking provider status" }]
    : query.isError ? [{ level, text: "Cloud: provider status unavailable" }]
    : active.length === 0 ? [{ level, text: "Cloud: all tracked SaaS and IaaS providers are clear" }]
    : [
      { level, text: `Cloud: ${active.length} active incident${active.length === 1 ? "" : "s"} across ${providers.length} provider${providers.length === 1 ? "" : "s"}` },
      ...active.slice(0, 5).map(outage => ({ level, text: `${outage.provider ?? "Unknown provider"}: ${outage.title || outage.service || "incident"}` })),
      ...(active.length > 5 ? [{ level, text: `+${active.length - 5} more` }] : []),
    ];
  return <Metric label="Cloud" level={level} value={query.isSuccess ? String(active.length) : ""} detail={detail}
    onClick={() => navigate("/threat-telemetry?tab=cloud")} />;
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
