import { useState } from "react";
import { ShieldOff } from "lucide-react";
import { PageShell, type PageTab } from "../components/ui/PageShell";
import { StatusDot } from "../components/ui/Badge";
import { EmptyState, SegmentedControl } from "../components/ui/Data";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth } from "../utils/AuthContext";
import { AIOPS_RCA_TABS, visibleTabs, type TabIdOf } from "../utils/pageTabs";
import { hasActionPermission } from "../utils/permissions";
import { formatTimeInChicago } from "../utils/timezone";
import { useRcaData } from "./aiops-rca/useRcaData";
import { BoardTab } from "./aiops-rca/BoardTab";
import { GlobalTab, PatternsTab } from "./aiops-rca/AnalysisTabs";

type TabId = TabIdOf<typeof AIOPS_RCA_TABS>;
const LIVE_OPTIONS = [{ id: "live", label: "Live" }, { id: "paused", label: "Paused" }] as const;

/**
 * AIOps RCA: live correlation of SolarWinds alerts with site, carrier, and regional context. Each tab needs its
 * `Tab: AIOps RCA -> ...` grant; actions need their own grants, and the server enforces all of them.
 */
export function AiopsRcaPage() {
  const { user } = useAuth();
  const tabs = visibleTabs(user, AIOPS_RCA_TABS);

  return tabs.length === 0 ? (
    <PageShell title="AIOps RCA">
      <EmptyState icon={ShieldOff} title="No AIOps RCA tabs" description="Your role does not include any AIOps RCA tabs. Contact an administrator to request access." />
    </PageShell>
  ) : <Rca tabs={tabs} />;
}

function Rca({ tabs }: { tabs: PageTab<TabId>[] }) {
  const { user } = useAuth();
  const [tab, setTab] = useTabParam(tabs);
  const [live, setLive] = useState(true);
  const [patternsRan, setPatternsRan] = useState(false);
  const can = (action: string) => hasActionPermission(user, action);
  const canAnalyze = can("Action: Run RCA Analysis");
  const permissions = { dispatch: can("Action: Dispatch RCA Tickets"), acknowledge: can("Action: Acknowledge RCA Alerts"), maintain: can("Action: Manage Site Maintenance") };
  const hasBoard = tabs.some(entry => entry.id === "board");
  const data = useRcaData({
    live,
    boardEnabled: hasBoard,
    analysisEnabled: canAnalyze && ((tab === "board" && hasBoard) || patternsRan),
    allowedSiteTypes: user?.allowed_site_types,
  });
  const runPatterns = () => {
    if (patternsRan) void data.analysis.refetch();
    else setPatternsRan(true);
  };

  return (
    <PageShell title="AIOps RCA" width="full"
      tabs={tabs} activeTab={tab} onTabChange={setTab}
      actions={hasBoard && <>
        <StatusDot tone={live ? "success" : "neutral"} pulse={live}>
          {live ? "Board every 10 s · analysis every 60 s" : "Updates paused"}
          {data.board.dataUpdatedAt > 0 && <span className="text-fg-muted"> · {formatTimeInChicago(new Date(data.board.dataUpdatedAt).toISOString())}</span>}
        </StatusDot>
        <SegmentedControl label="Live updates" options={LIVE_OPTIONS} value={live ? "live" : "paused"} onChange={id => setLive(id === "live")} />
      </>}>
      {tab === "board" && <BoardTab data={data} permissions={permissions} canAnalyze={canAnalyze} />}
      {tab === "patterns" && <PatternsTab data={data} canAnalyze={canAnalyze} run={runPatterns} ran={patternsRan} />}
      {tab === "global" && <GlobalTab canGenerate={can("Action: Generate Reports")} />}
    </PageShell>
  );
}
