import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { RefreshCw, ShieldOff } from "lucide-react";
import { PageShell, type PageTab } from "../components/ui/PageShell";
import { Button } from "../components/ui/Button";
import { EmptyState } from "../components/ui/Data";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth } from "../utils/AuthContext";
import { REGIONAL_GRID_TABS, visibleTabs } from "../utils/pageTabs";
import api, { getApiErrorMessage } from "../utils/api";
import { hasActionPermission } from "../utils/permissions";
import { toast } from "../utils/toast";
import { useRegionalData, type TabId } from "./regional-grid/useRegionalData";
import { FeedNotices } from "./regional-grid/FeedNotices";
import { GeospatialTab } from "./regional-grid/GeospatialTab";
import { ExecutiveTab, type ExecutiveBriefResult } from "./regional-grid/ExecutiveTab";
import { HazardTab, type HazardBriefResult } from "./regional-grid/HazardTab";
import { MatrixTab } from "./regional-grid/MatrixTab";
import { AlertsTab } from "./regional-grid/AlertsTab";
import { AtmosTab } from "./regional-grid/AtmosTab";

/** Tabs whose grants allow `/regional/sync-hazards`. */
const SYNC_TABS: TabId[] = ["geospatial", "executive", "hazard"];

/**
 * Regional Grid: NWS, SPC, USGS, and wildfire hazards against monitored sites across Arkansas and its 50-mile border
 * strip. Each tab needs its `Tab: Regional Grid -> ...` grant.
 */
export function RegionalGridPage() {
  const { user } = useAuth();
  const tabs = visibleTabs(user, REGIONAL_GRID_TABS);

  return tabs.length === 0 ? (
    <PageShell title="Regional Grid">
      <EmptyState icon={ShieldOff} title="No Regional Grid tabs" description="Your role does not include any Regional Grid tabs. Contact an administrator to request access." />
    </PageShell>
  ) : <RegionalGrid tabs={tabs} />;
}

function RegionalGrid({ tabs }: { tabs: PageTab<TabId>[] }) {
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const [tab, setTab] = useTabParam(tabs);
  const data = useRegionalData(tab);
  // Kept here so generated briefings survive switching tabs.
  const [briefing, setBriefing] = useState<ExecutiveBriefResult | null>(null);
  const [hazardBriefing, setHazardBriefing] = useState<HazardBriefResult | null>(null);
  const canSync = hasActionPermission(user, "data.sync") && SYNC_TABS.includes(tab);

  const sync = useMutation({
    mutationFn: () => api.post("/regional/sync-hazards"),
    onSuccess: () => {
      queryClient.invalidateQueries({ predicate: query => String(query.queryKey[0]).startsWith("regional-") });
      toast({ tone: "success", title: "Regional hazards synced" });
    },
    onError: error => toast({ tone: "danger", title: "Hazard sync failed", message: getApiErrorMessage(error) }),
  });

  return (
    <PageShell title="Regional Grid"
      actions={canSync && <Button size="sm" icon={RefreshCw} loading={sync.isPending} onClick={() => sync.mutate()}>Sync hazards</Button>}
      tabs={tabs} activeTab={tab} onTabChange={setTab}>
      <div className="grid gap-4">
        <FeedNotices tab={tab} data={data} />
        {tab === "geospatial" && <GeospatialTab data={data} />}
        {tab === "executive" && (
          <ExecutiveTab data={data} briefing={briefing} setBriefing={setBriefing}
            canGenerate={hasActionPermission(user, "reports.generate")} canSendEmail={hasActionPermission(user, "email.send")} />
        )}
        {tab === "hazard" && (
          <HazardTab data={data} briefing={hazardBriefing} setBriefing={setHazardBriefing}
            canGenerate={hasActionPermission(user, "reports.generate")} canSendEmail={hasActionPermission(user, "email.send")} />
        )}
        {tab === "matrix" && <MatrixTab sites={data.sites} loading={data.locationsLoading} />}
        {tab === "alerts" && <AlertsTab feedStatus={data.feed.nwsStatus} nowMs={data.currentTimeMs} />}
        {tab === "atmos" && <AtmosTab sites={data.sites} geojson={data.geojson} feedStatus={data.feed.nwsStatus} nowMs={data.currentTimeMs} />}
      </div>
    </PageShell>
  );
}
