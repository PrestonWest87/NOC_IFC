import { ShieldOff } from "lucide-react";
import { PageShell, type PageTab } from "../components/ui/PageShell";
import { EmptyState } from "../components/ui/Data";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth } from "../utils/AuthContext";
import { getAllowedTabs, hasActionPermission, hasPagePermission, isAdministrator } from "../utils/permissions";
import { RssTab } from "./threat-telemetry/RssTab";
import { KevTab } from "./threat-telemetry/KevTab";
import { CloudTab } from "./threat-telemetry/CloudTab";
import { CrimeTab } from "./threat-telemetry/CrimeTab";

type TabId = "rss" | "kev" | "cloud" | "crime";

/** Tabs with the `Tab: Threat Telemetry -> ...` grant id each needs (see utils/permissions). */
const TABS: (PageTab<TabId> & { grant: string })[] = [
  { id: "rss", label: "RSS triage", grant: "0" },
  { id: "kev", label: "CISA KEV", grant: "1" },
  { id: "cloud", label: "Cloud services", grant: "2" },
  { id: "crime", label: "Perimeter crime", grant: "3" },
];
const EYEBROW = "Intelligence · Feed triage";

/**
 * Threat Telemetry: RSS triage, CISA KEVs, cloud service health, and perimeter crime. Each tab needs its
 * `Tab: Threat Telemetry -> ...` grant; manual syncs need `Action: Manually Sync Data`.
 */
export function ThreatTelemetryPage() {
  const { user } = useAuth();
  const allowed = new Set(getAllowedTabs(user?.allowed_actions, "threatTelemetry"));
  const tabs = TABS.filter(tab => isAdministrator(user) || allowed.has(tab.grant));

  return tabs.length === 0 ? (
    <PageShell eyebrow={EYEBROW} title="Threat Telemetry">
      <EmptyState icon={ShieldOff} title="No telemetry tabs" description="Your role does not include any Threat Telemetry tabs. Contact an administrator to request access." />
    </PageShell>
  ) : <Telemetry tabs={tabs} />;
}

function Telemetry({ tabs }: { tabs: PageTab<TabId>[] }) {
  const { user } = useAuth();
  const [tab, setTab] = useTabParam(tabs);
  const canSync = hasActionPermission(user, "Action: Manually Sync Data");
  // Article actions are served by the dashboard API, which also checks its page and Operational tab grants.
  const dashboardArticles = hasPagePermission(user, "Global Dashboards") && hasActionPermission(user, "Tab: Dashboards -> Operational");

  return (
    <PageShell eyebrow={EYEBROW} title="Threat Telemetry" description="Triage external reporting and regional signals."
      tabs={tabs} activeTab={tab} onTabChange={setTab} width="full">
      {tab === "rss" && (
        <RssTab canSync={canSync} actions={{
          canPin: dashboardArticles && hasActionPermission(user, "Action: Pin Articles"),
          canBoost: dashboardArticles && hasActionPermission(user, "Action: Boost Threat Score"),
          canBluf: dashboardArticles && hasActionPermission(user, "Action: Trigger AI Functions"),
        }} />
      )}
      {tab === "kev" && <KevTab canSync={canSync} />}
      {tab === "cloud" && <CloudTab canSync={canSync} />}
      {tab === "crime" && <CrimeTab canSync={canSync} />}
    </PageShell>
  );
}
