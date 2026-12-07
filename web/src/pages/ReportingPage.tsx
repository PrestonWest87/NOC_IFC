import { ShieldOff } from "lucide-react";
import { PageShell, type PageTab } from "../components/ui/PageShell";
import { EmptyState } from "../components/ui/Data";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth } from "../utils/AuthContext";
import { getAllowedTabs, hasActionPermission, isAdministrator } from "../utils/permissions";
import { DailyFusionTab } from "./reporting/DailyFusionTab";
import { ReportBuilderTab } from "./reporting/ReportBuilderTab";
import { LibraryTab } from "./reporting/LibraryTab";

type TabId = "daily" | "builder" | "library";

/** Tab ids double as grant ids in utils/permissions. */
const TABS: PageTab<TabId>[] = [
  { id: "daily", label: "Daily Fusion" },
  { id: "builder", label: "Report builder" },
  { id: "library", label: "Shared library" },
];

/** Reporting & Briefings: the Daily Fusion archive, the custom report builder, and the shared report library. */
export function ReportingPage() {
  const { user } = useAuth();
  const allowed = new Set(getAllowedTabs(user?.allowed_actions, "reporting"));
  const tabs = TABS.filter(tab => isAdministrator(user) || allowed.has(tab.id));

  return tabs.length === 0 ? (
    <PageShell title="Reporting & Briefings">
      <EmptyState icon={ShieldOff} title="No reporting tabs" description="Your role does not include any Reporting tabs. Contact an administrator to request access." />
    </PageShell>
  ) : <Reporting tabs={tabs} />;
}

function Reporting({ tabs }: { tabs: PageTab<TabId>[] }) {
  const { user } = useAuth();
  const [tab, setTab] = useTabParam(tabs);
  const canGenerate = hasActionPermission(user, "Action: Generate Reports");
  const canDispatch = hasActionPermission(user, "Action: Dispatch Exec Report");
  return (
    <PageShell title="Reporting & Briefings" tabs={tabs} activeTab={tab} onTabChange={setTab}>
      {tab === "daily" && <DailyFusionTab canGenerate={canGenerate} canDispatch={canDispatch} />}
      {tab === "builder" && <ReportBuilderTab canGenerate={canGenerate} canDispatch={canDispatch} />}
      {tab === "library" && <LibraryTab canDelete={canDispatch} />}
    </PageShell>
  );
}
