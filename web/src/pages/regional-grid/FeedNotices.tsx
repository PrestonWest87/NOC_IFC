import type { ReactNode } from "react";
import { Notice } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { formatDt, STALE_STATUSES } from "./geo";
import type { RegionalData, TabId } from "./useRegionalData";

/**
 * Feed-health warnings above the tab content. A failed or stale feed must never read as "no alerts", so each
 * condition is stated explicitly.
 */
export function FeedNotices({ tab, data }: { tab: TabId; data: RegionalData }) {
  const { feed } = data;
  const nws = feed.nwsMeta;
  const otherStale = feed.staleFeeds.filter(name => !name.startsWith("nws_"));
  const notices: { key: string; tone: "warning" | "danger"; body: ReactNode }[] = [];

  if (feed.nwsEnabled && nws && STALE_STATUSES.includes(nws.status)) {
    notices.push({
      key: "nws-stale", tone: "warning",
      body: <>NWS active-alert feed is {nws.status}.
        {nws.last_success_at ? ` Last verified ${formatDt(nws.last_success_at)}.` : " No successful NWS fetch is recorded yet."}
        {nws.last_error && ` Latest fetch error: ${nws.last_error}.`}
        {nws.retry_after_at && ` Polling deferred until ${formatDt(nws.retry_after_at)}.`}
        {" "}Expired CAP messages are excluded from active views.</>,
    });
  }
  if (feed.nwsEnabled && feed.nwsError) notices.push({ key: "nws-error", tone: "danger", body: "The NWS alert snapshot could not be read from the application API. Do not read this as “no active alerts.”" });
  if (feed.geoMapEnabled && feed.otherError) notices.push({ key: "other-error", tone: "danger", body: "One or more SPC or USGS overlay layers could not be loaded." });
  if (feed.nwsEnabled && feed.nwsFallback) {
    notices.push({ key: "nws-fallback", tone: "warning", body: `${feed.nwsFallbackCount || "Some"} NWS alert(s) lack precise polygon or county geometry and use a state-level or unresolved coverage fallback. They stay in the log; their map footprint may be broader or text-only.` });
  }
  if (feed.nwsEnabled && feed.usgsFallback) notices.push({ key: "usgs", tone: "warning", body: "USGS is using conservative regional query bounds because precise Arkansas boundary geometry is unavailable." });

  if (tab === "geospatial") {
    if (otherStale.length) notices.push({ key: "stale", tone: "warning", body: `Unavailable or stale regional feeds: ${otherStale.join(", ")}.` });
    const fire = feed.wildfireMeta;
    if (data.toggles.active_wildfires && fire && ["stale", "error"].includes(fire.status)) {
      notices.push({
        key: "fire-stale", tone: "warning",
        body: <>WFCA wildfire data is {fire.status}.
          {fire.last_success_at ? ` Last verified ${formatDt(fire.last_success_at)}.` : " No successful WFCA fetch is recorded yet."}
          {fire.last_error && ` Latest fetch error: ${fire.last_error}.`}
          {" "}The last successful fire snapshot stays visible when available.</>,
      });
    }
    if (data.toggles.active_wildfires && data.wildfiresError) {
      notices.push({ key: "fire-error", tone: "danger", body: <span className="flex flex-wrap items-center gap-2">WFCA wildfire data could not be read from the application API.<Button size="sm" variant="ghost" onClick={() => data.refetchWildfires()}>Retry</Button></span> });
    }
    if (data.compileError) {
      notices.push({ key: "compile", tone: "danger", body: <span className="flex flex-wrap items-center gap-2">Regional hazard layers could not be compiled.<Button size="sm" variant="ghost" onClick={() => data.refetchCompile()}>Retry</Button></span> });
    }
    if (data.unresolvedAlerts.length) {
      notices.push({ key: "zone", tone: "warning", body: `${data.unresolvedAlerts.length} active NWS alert(s) lack a drawable boundary. See the Weather alerts log; their source areas are kept with explicit coverage precision.` });
    }
  }

  if (!notices.length) return null;
  return <div className="grid gap-2">{notices.map(notice => <Notice key={notice.key} tone={notice.tone}>{notice.body}</Notice>)}</div>;
}
