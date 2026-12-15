import { useNavigate } from "react-router-dom";
import { activeIncidents, useActiveCloudOutages } from "../../pages/threat-telemetry/cloud";
import { StatusMetric, type Level } from "./StatusMetric";

/**
 * Cloud availability: active provider incidents, counted the same way as the Cloud services tab (which it opens).
 * Render only with the Threat Telemetry page and Cloud services tab grants, which the endpoint requires.
 */
export function CloudWidget() {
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
  return <StatusMetric label="Cloud" level={level} value={query.isSuccess ? String(active.length) : ""} detail={detail}
    onClick={() => navigate("/threat-telemetry?tab=cloud")} />;
}
