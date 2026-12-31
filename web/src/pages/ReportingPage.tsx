import { ShieldOff } from "lucide-react";
import { PageShell, type PageTab } from "../components/ui/PageShell";
import { EmptyState } from "../components/ui/Data";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth } from "../utils/AuthContext";
import { REPORTING_TABS, visibleTabs, type TabIdOf } from "../utils/pageTabs";
import { hasActionPermission } from "../utils/permissions";
import { DailyFusionTab } from "./reporting/DailyFusionTab";
import { ReportBuilderTab } from "./reporting/ReportBuilderTab";
import { LibraryTab } from "./reporting/LibraryTab";

type TabId = TabIdOf<typeof REPORTING_TABS>;

/** Reporting & Briefings: the Daily Fusion archive, the custom report builder, and the shared report library. */
export function ReportingPage() {
  const { user } = useAuth();
  const tabs = visibleTabs(user, REPORTING_TABS);

  return tabs.length === 0 ? (
    <PageShell title="Reporting & Briefings">
      <EmptyState icon={ShieldOff} title="No reporting tabs" description="You don't currently have access to any Reporting tabs. Ask an administrator to review your permissions." />
    </PageShell>
  ) : <Reporting tabs={tabs} />;
}

function Reporting({ tabs }: { tabs: PageTab<TabId>[] }) {
  const { user } = useAuth();
  const [tab, setTab] = useTabParam(tabs);
  const canGenerate = hasActionPermission(user, "reports.generate");
  const canDispatch = hasActionPermission(user, "reports.dispatch");
  const canManageLibrary = hasActionPermission(user, "reports.library.manage");
  return (
    <PageShell title="Reporting & Briefings" tabs={tabs} activeTab={tab} onTabChange={setTab}>
      {tab === "daily" && <DailyFusionTab canGenerate={canGenerate} canDispatch={canDispatch} />}
      {tab === "builder" && <ReportBuilderTab canGenerate={canGenerate} canDispatch={canDispatch} canSave={canManageLibrary} />}
      {tab === "library" && <LibraryTab canDelete={canManageLibrary} />}
    </PageShell>
  );
}
