import { ShieldOff } from "lucide-react";
import { PageShell, type PageTab } from "../components/ui/PageShell";
import { EmptyState } from "../components/ui/Data";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth } from "../utils/AuthContext";
import { DASHBOARD_TABS, visibleTabs, type TabIdOf } from "../utils/pageTabs";
import { hasActionPermission, hasPagePermission } from "../utils/permissions";
import { BriefPanel } from "./dashboard/BriefPanel";
import { useBriefs } from "./dashboard/briefs";
import { OperationalTab } from "./dashboard/OperationalTab";
import { GlobalRiskTab } from "./dashboard/GlobalRiskTab";
import { InternalRiskTab } from "./dashboard/InternalRiskTab";
import { InfrastructureTab } from "./dashboard/InfrastructureTab";

type TabId = TabIdOf<typeof DASHBOARD_TABS>;

/**
 * Global Dashboards: the operational picture, global and internal CIS risk, the unified executive brief, and infrastructure stability.
 * Each tab needs its `Tab: Dashboards -> ...` grant; generation, broadcast, and article actions need their own action grants.
 */
export function DashboardPage() {
  const { user } = useAuth();
  const tabs = visibleTabs(user, DASHBOARD_TABS);

  return tabs.length === 0 ? (
    <PageShell title="Global Dashboards">
      <EmptyState icon={ShieldOff} title="No dashboard tabs" description="You don't currently have access to any Global Dashboards tabs. Ask an administrator to review your permissions." />
    </PageShell>
  ) : <Dashboards tabs={tabs} />;
}

function Dashboards({ tabs }: { tabs: PageTab<TabId>[] }) {
  const { user } = useAuth();
  const [tab, setTab] = useTabParam(tabs);
  const briefs = useBriefs().data;

  const canGenerateReports = hasActionPermission(user, "reports.generate");
  const canBroadcast = hasActionPermission(user, "reports.dispatch");
  const canViewTelemetry = hasPagePermission(user, "Threat Telemetry");

  return (
    <PageShell
      title="Global Dashboards"
      tabs={tabs}
      activeTab={tab}
      onTabChange={setTab}
    >
      {tab === "operational" && (
        <OperationalTab briefs={briefs} permissions={{
          canPin: hasActionPermission(user, "threat.articles.pin"),
          canBoost: hasActionPermission(user, "threat.articles.boost"),
          canViewCisa: canViewTelemetry && hasActionPermission(user, "tab.threat-telemetry.cisa-kev"),
          canViewCloud: canViewTelemetry && hasActionPermission(user, "tab.threat-telemetry.cloud"),
          canGenerateReports,
          // The audit runs through the AIOps Global correlation report, which checks that page and tab too.
          canRunAudit: hasActionPermission(user, "aiops.rca.run") && hasPagePermission(user, "AIOps RCA")
            && hasActionPermission(user, "tab.aiops-rca.correlation"),
        }} />
      )}
      {tab === "global" && <GlobalRiskTab briefs={briefs} canGenerate={canGenerateReports} canBroadcast={canBroadcast} />}
      {tab === "internal" && (
        <InternalRiskTab briefs={briefs} canGenerateSnapshot={hasActionPermission(user, "risk.snapshot.generate")}
          canGenerateBrief={canGenerateReports} canBroadcast={canBroadcast} />
      )}
      {tab === "brief" && (
        <div>
          <BriefPanel
            kind="unified"
            eyebrow="Executive summary"
            title="Unified risk brief"
            description="Global OSINT threats and internal asset vulnerabilities in one executive synthesis. Generated every 6 hours."
            content={briefs?.unified_brief}
            generatedAt={briefs?.unified_brief_time}
            canGenerate={canGenerateReports}
            canBroadcast={canBroadcast}
            broadcastEndpoint="/email/broadcast-brief"
            emptyMessage="The background scheduler generates this brief every 6 hours. Check back shortly or regenerate it now."
          />
        </div>
      )}
      {tab === "infrastructure" && <InfrastructureTab canImport={hasActionPermission(user, "reports.infrastructure.import")} canGenerate={canGenerateReports}
        canReadEmail={hasPagePermission(user, "page.operational-email")} />}
    </PageShell>
  );
}
