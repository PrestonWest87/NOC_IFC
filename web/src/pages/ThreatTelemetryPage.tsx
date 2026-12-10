import { ShieldOff } from "lucide-react";
import { PageShell, type PageTab } from "../components/ui/PageShell";
import { EmptyState } from "../components/ui/Data";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth } from "../utils/AuthContext";
import { THREAT_TELEMETRY_TABS, visibleTabs, type TabIdOf } from "../utils/pageTabs";
import { hasActionPermission, hasPagePermission } from "../utils/permissions";
import { RssTab } from "./threat-telemetry/RssTab";
import { KevTab } from "./threat-telemetry/KevTab";
import { CloudTab } from "./threat-telemetry/CloudTab";
import { CrimeTab } from "./threat-telemetry/CrimeTab";

type TabId = TabIdOf<typeof THREAT_TELEMETRY_TABS>;

/**
 * Threat Telemetry: RSS triage, CISA KEVs, cloud service health, and perimeter crime. Each tab needs its
 * `Tab: Threat Telemetry -> ...` grant; manual syncs need `Action: Manually Sync Data`.
 */
export function ThreatTelemetryPage() {
  const { user } = useAuth();
  const tabs = visibleTabs(user, THREAT_TELEMETRY_TABS);

  return tabs.length === 0 ? (
    <PageShell title="Threat Telemetry">
      <EmptyState icon={ShieldOff} title="No telemetry tabs" description="Your role does not include any Threat Telemetry tabs. Contact an administrator to request access." />
    </PageShell>
  ) : <Telemetry tabs={tabs} />;
}

function Telemetry({ tabs }: { tabs: PageTab<TabId>[] }) {
  const { user } = useAuth();
  const [tab, setTab] = useTabParam(tabs);
  const canSync = hasActionPermission(user, "data.sync");
  // Article actions are served by the dashboard API, which also checks its page and Operational tab grants.
  const dashboardArticles = hasPagePermission(user, "Global Dashboards") && hasActionPermission(user, "tab.dashboards.operational");

  return (
    <PageShell title="Threat Telemetry"
      tabs={tabs} activeTab={tab} onTabChange={setTab} width="full">
      {tab === "rss" && (
        <RssTab canSync={canSync} actions={{
          canPin: dashboardArticles && hasActionPermission(user, "threat.articles.pin"),
          canBoost: dashboardArticles && hasActionPermission(user, "threat.articles.boost"),
          canBluf: dashboardArticles && hasActionPermission(user, "ai.functions.trigger"),
        }} />
      )}
      {tab === "kev" && <KevTab canSync={canSync} />}
      {tab === "cloud" && <CloudTab canSync={canSync} />}
      {tab === "crime" && <CrimeTab canSync={canSync} />}
    </PageShell>
  );
}
