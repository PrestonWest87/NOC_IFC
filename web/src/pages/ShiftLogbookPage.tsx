import { ShieldOff } from "lucide-react";
import { PageShell, type PageTab } from "../components/ui/PageShell";
import { EmptyState } from "../components/ui/Data";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth } from "../utils/AuthContext";
import { SHIFT_LOGBOOK_TABS, visibleTabs, type TabIdOf } from "../utils/pageTabs";
import { hasActionPermission, hasPagePermission } from "../utils/permissions";
import { ActiveShiftTab } from "./shift-logbook/ActiveShiftTab";
import { HistoryTab } from "./shift-logbook/HistoryTab";

type TabId = TabIdOf<typeof SHIFT_LOGBOOK_TABS>;

/** Shift Logbook: today's running log with entry and handoff-report tools, and the searchable log history. */
export function ShiftLogbookPage() {
  const { user } = useAuth();
  const tabs = visibleTabs(user, SHIFT_LOGBOOK_TABS);

  return tabs.length === 0 ? (
    <PageShell title="Shift Logbook">
      <EmptyState icon={ShieldOff} title="No logbook tabs" description="You don't currently have access to any Shift Logbook tabs. Ask an administrator to review your permissions." />
    </PageShell>
  ) : <Logbook tabs={tabs} />;
}

function Logbook({ tabs }: { tabs: PageTab<TabId>[] }) {
  const { user } = useAuth();
  const [tab, setTab] = useTabParam(tabs);
  // Drafting runs the AIOps analysis, which needs the Active Board or Predictive Analytics tab.
  const canDraft = hasPagePermission(user, "AIOps RCA") && hasActionPermission(user, "aiops.rca.run")
    && (hasActionPermission(user, "tab.aiops-rca.board") || hasActionPermission(user, "tab.aiops-rca.predictive"));
  return (
    <PageShell title="Shift Logbook" tabs={tabs} activeTab={tab} onTabChange={setTab}>
      {tab === "active" && (
        <ActiveShiftTab
          canSubmit={hasActionPermission(user, "logbook.entries.submit")}
          canDraft={canDraft}
          canGenerate={hasActionPermission(user, "reports.generate")} />
      )}
      {tab === "history" && <HistoryTab canAllRoles={hasActionPermission(user, "logbook.roles.all")} />}
    </PageShell>
  );
}
