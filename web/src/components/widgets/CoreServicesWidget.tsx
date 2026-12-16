import axios from "axios";
import { useQuery } from "@tanstack/react-query";
import { Wrench } from "lucide-react";
import api from "../../utils/api";
import { activeIncidents, useActiveCloudOutages } from "../../pages/threat-telemetry/cloud";
import { useSystemStatus, type ProcessHealth, type SystemStatus } from "../../hooks/useSystemStatus";
import { useAppStore } from "../../store/useAppStore";
import { StatusMetric, type Level } from "./StatusMetric";

type Tick = { key: string; label: string; level: Level; detail: string };

/** Down beats degraded beats unknown beats OK. */
function worst(levels: Level[]): Level {
  return (["down", "warn", "unknown"] as const).find(level => levels.includes(level)) ?? "ok";
}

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

/** Business cloud platforms the NOC depends on, tracked through Cloud services. */
const CORE_PROVIDERS = ["SAP", "AWS", "Azure"] as const;

/**
 * Core services: one metric that rolls up API reachability, database readiness, worker and webhook heartbeats,
 * (for AIOps users) the live WebSocket feed, and (for Cloud services users) SAP, AWS, and Azure incidents, each
 * listed on hover, plus a Maintenance chip during restores. Polls `/system/status` every 15 seconds.
 */
export function CoreServicesWidget({ showLiveFeed, showCloud }: { showLiveFeed: boolean; showCloud: boolean }) {
  const connected = useAppStore(state => state.connected);
  const query = useSystemStatus();
  const cloud = useActiveCloudOutages(showCloud);
  const providerConfig = useQuery({
    queryKey: ["cloud-provider-config"],
    queryFn: () => api.get<{ sap_configured: boolean }>("/threat/cloud-provider-config").then(response => response.data),
    staleTime: 300000,
    enabled: showCloud,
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
  if (showCloud) {
    const active = activeIncidents(cloud.data);
    for (const provider of CORE_PROVIDERS) {
      // An optional feed that is not set up is not a service problem; leave it out of the count.
      if (provider === "SAP" && providerConfig.data?.sap_configured === false) continue;
      const incidents = active.filter(outage => outage.provider === provider);
      const tick = (level: Level, detail: string): Tick => ({ key: provider, label: provider, level, detail: `${provider}: ${detail}` });
      ticks.push(
        cloud.isPending ? tick("unknown", "checking provider status")
        : cloud.isError ? tick("unknown", "provider status unavailable")
        : incidents.length ? tick("warn", `${incidents.length} active incident${incidents.length === 1 ? "" : "s"} · ${incidents[0].title || incidents[0].service || "incident"}`)
        : tick("ok", "no active incidents"),
      );
    }
  }

  return (
    <div className="flex items-center gap-1 sm:gap-3">
      {maintenance && (
        <span className="inline-flex items-center gap-1.5 rounded-sm bg-accent-yellow/15 px-2 py-1 text-[11px] font-semibold text-accent-yellow">
          <Wrench className="size-3.5" aria-hidden />
          <span className="hidden sm:inline">Maintenance</span>
        </span>
      )}
      <StatusMetric label="Services" level={worst(ticks.map(tick => tick.level))}
        value={checking ? "" : `${ticks.filter(tick => tick.level === "ok").length}/${ticks.length}`}
        detail={ticks.map(tick => ({ level: tick.level, text: tick.detail }))} />
    </div>
  );
}
