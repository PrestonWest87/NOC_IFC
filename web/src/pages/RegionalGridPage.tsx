import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { RefreshCw, ShieldOff } from "lucide-react";
import { PageShell, type PageTab } from "../components/ui/PageShell";
import { Button } from "../components/ui/Button";
import { EmptyState } from "../components/ui/Data";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth } from "../utils/AuthContext";
import api, { getApiErrorMessage } from "../utils/api";
import { getAllowedTabs, hasActionPermission, isAdministrator } from "../utils/permissions";
import { toast } from "../utils/toast";
import { useRegionalData, type TabId } from "./regional-grid/useRegionalData";
import { FeedNotices } from "./regional-grid/FeedNotices";
import { GeospatialTab } from "./regional-grid/GeospatialTab";
import { ExecutiveTab } from "./regional-grid/ExecutiveTab";
import { HazardTab } from "./regional-grid/HazardTab";
import { MatrixTab } from "./regional-grid/MatrixTab";
import { AlertsTab } from "./regional-grid/AlertsTab";
import { AtmosTab } from "./regional-grid/AtmosTab";

/** Tab ids double as the `Tab: Regional Grid -> ...` grant ids in utils/permissions. */
const TABS: PageTab<TabId>[] = [
  { id: "geospatial", label: "Geospatial overlay" },
  { id: "executive", label: "Executive dashboard" },
  { id: "hazard", label: "Hazard analytics" },
  { id: "matrix", label: "Location matrix" },
  { id: "alerts", label: "Weather alerts log" },
  { id: "atmos", label: "Atmos weather" },
];
/** Tabs whose grants allow `/regional/sync-hazards`. */
const SYNC_TABS: TabId[] = ["geospatial", "executive", "hazard"];
const EYEBROW = "Physical risk · Regional operations";

/**
 * Regional Grid: NWS, SPC, USGS, and wildfire hazards against monitored sites across Arkansas and its 50-mile border
 * strip. Each tab needs its `Tab: Regional Grid -> ...` grant.
 */
export function RegionalGridPage() {
  const { user } = useAuth();
  const allowed = new Set(getAllowedTabs(user?.allowed_actions, "regionalGrid"));
  const tabs = TABS.filter(tab => isAdministrator(user) || allowed.has(tab.id));

  return tabs.length === 0 ? (
    <PageShell eyebrow={EYEBROW} title="Regional Grid">
      <EmptyState icon={ShieldOff} title="No Regional Grid tabs" description="Your role does not include any Regional Grid tabs. Contact an administrator to request access." />
    </PageShell>
  ) : <RegionalGrid tabs={tabs} />;
}

function RegionalGrid({ tabs }: { tabs: PageTab<TabId>[] }) {
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const [tab, setTab] = useTabParam(tabs);
  const data = useRegionalData(tab);
  // Kept here so a generated briefing survives switching tabs.
  const [briefing, setBriefing] = useState<string | null>(null);
  const canSync = hasActionPermission(user, "Action: Manually Sync Data") && SYNC_TABS.includes(tab);

  const sync = useMutation({
    mutationFn: () => api.post("/regional/sync-hazards"),
    onSuccess: () => {
      queryClient.invalidateQueries({ predicate: query => String(query.queryKey[0]).startsWith("regional-") });
      toast({ tone: "success", title: "Regional hazards synced" });
    },
    onError: error => toast({ tone: "danger", title: "Hazard sync failed", message: getApiErrorMessage(error) }),
  });

  return (
    <PageShell eyebrow={EYEBROW} title="Regional Grid" description="Weather, hazards, and monitored sites in one spatial view."
      actions={canSync && <Button size="sm" icon={RefreshCw} loading={sync.isPending} onClick={() => sync.mutate()}>Sync hazards</Button>}
      tabs={tabs} activeTab={tab} onTabChange={setTab} width="full">
      <div className="grid gap-4">
        <FeedNotices tab={tab} data={data} />
        {tab === "geospatial" && <GeospatialTab data={data} />}
        {tab === "executive" && (
          <ExecutiveTab data={data} briefing={briefing} setBriefing={setBriefing}
            canGenerate={hasActionPermission(user, "Action: Generate Reports")} canSendEmail={hasActionPermission(user, "Action: Send Email")} />
        )}
        {tab === "hazard" && <HazardTab data={data} canSendEmail={hasActionPermission(user, "Action: Send Email")} />}
        {tab === "matrix" && <MatrixTab sites={data.sites} loading={data.locationsLoading} />}
        {tab === "alerts" && <AlertsTab feedStatus={data.feed.nwsStatus} nowMs={data.currentTimeMs} />}
        {tab === "atmos" && <AtmosTab sites={data.sites} geojson={data.geojson} feedStatus={data.feed.nwsStatus} nowMs={data.currentTimeMs} />}
      </div>
    </PageShell>
  );
}
