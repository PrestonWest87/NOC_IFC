import { ShieldOff } from "lucide-react";
import { PageShell, type PageTab } from "../components/ui/PageShell";
import { EmptyState } from "../components/ui/Data";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth } from "../utils/AuthContext";
import { getAllowedTabs, hasActionPermission, hasPagePermission, isAdministrator } from "../utils/permissions";
import { BriefPanel } from "./dashboard/BriefPanel";
import { useBriefs } from "./dashboard/briefs";
import { OperationalTab } from "./dashboard/OperationalTab";
import { GlobalRiskTab } from "./dashboard/GlobalRiskTab";
import { InternalRiskTab } from "./dashboard/InternalRiskTab";

type TabId = "operational" | "global" | "internal" | "brief";

/** Tabs with the `Tab: Dashboards -> ...` grant id each needs (see utils/permissions). */
const TABS: (PageTab<TabId> & { grant: string })[] = [
  { id: "operational", label: "Operational", grant: "0" },
  { id: "global", label: "Global risk", grant: "1" },
  { id: "internal", label: "Internal risk", grant: "2" },
  { id: "brief", label: "Unified brief", grant: "3" },
];

/**
 * Global Dashboards: the operational picture, global and internal CIS risk, and the unified executive brief.
 * Each tab needs its `Tab: Dashboards -> ...` grant; generation, broadcast, and article actions need their own action grants.
 */
export function DashboardPage() {
  const { user } = useAuth();
  const allowed = new Set(getAllowedTabs(user?.allowed_actions, "dashboard"));
  const tabs = TABS.filter(tab => isAdministrator(user) || allowed.has(tab.grant));

  return tabs.length === 0 ? (
    <PageShell eyebrow="Operations · Situational awareness" title="Global Dashboards">
      <EmptyState icon={ShieldOff} title="No dashboard tabs" description="Your role does not include any Global Dashboards tabs. Contact an administrator to request access." />
    </PageShell>
  ) : <Dashboards tabs={tabs} />;
}

function Dashboards({ tabs }: { tabs: PageTab<TabId>[] }) {
  const { user } = useAuth();
  const [tab, setTab] = useTabParam(tabs);
  const briefs = useBriefs().data;

  const canGenerateReports = hasActionPermission(user, "Action: Generate Reports");
  const canBroadcast = hasActionPermission(user, "Action: Dispatch Exec Report");
  const canViewTelemetry = hasPagePermission(user, "Threat Telemetry");

  return (
    <PageShell
      eyebrow="Operations · Situational awareness"
      title="Global Dashboards"
      description="A concise read on current posture and the work that needs attention."
      tabs={tabs}
      activeTab={tab}
      onTabChange={setTab}
      width={tab === "operational" ? "full" : "contained"}
    >
      {tab === "operational" && (
        <OperationalTab briefs={briefs} permissions={{
          canPin: hasActionPermission(user, "Action: Pin Articles"),
          canBoost: hasActionPermission(user, "Action: Boost Threat Score"),
          canViewCisa: canViewTelemetry && hasActionPermission(user, "Tab: Threat Telemetry -> CISA KEV"),
          canViewCloud: canViewTelemetry && hasActionPermission(user, "Tab: Threat Telemetry -> Cloud Services"),
          canGenerateReports,
          canRunAudit: hasActionPermission(user, "Action: Run RCA Analysis"),
        }} />
      )}
      {tab === "global" && <GlobalRiskTab briefs={briefs} canGenerate={canGenerateReports} canBroadcast={canBroadcast} />}
      {tab === "internal" && (
        <InternalRiskTab briefs={briefs} canGenerateSnapshot={hasActionPermission(user, "Action: Generate Risk Snapshot")}
          canGenerateBrief={canGenerateReports} canBroadcast={canBroadcast} />
      )}
      {tab === "brief" && (
        <div className="max-w-[1100px]">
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
    </PageShell>
  );
}
