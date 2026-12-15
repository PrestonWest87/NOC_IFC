import { ShieldOff } from "lucide-react";
import { PageShell, type PageTab } from "../components/ui/PageShell";
import { EmptyState } from "../components/ui/Data";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth } from "../utils/AuthContext";
import { SHIFT_LOGBOOK_TABS, visibleTabs, type TabIdOf } from "../utils/pageTabs";
import { hasActionPermission, hasPagePermission, isAdministrator } from "../utils/permissions";
import { ActiveShiftTab } from "./shift-logbook/ActiveShiftTab";
import { HistoryTab } from "./shift-logbook/HistoryTab";

type TabId = TabIdOf<typeof SHIFT_LOGBOOK_TABS>;

/** Shift Logbook: today's running log with entry and handoff-report tools, and the searchable log history. */
export function ShiftLogbookPage() {
  const { user } = useAuth();
  const tabs = visibleTabs(user, SHIFT_LOGBOOK_TABS);

  return tabs.length === 0 ? (
    <PageShell title="Shift Logbook">
      <EmptyState icon={ShieldOff} title="No logbook tabs" description="Your role does not include any Shift Logbook tabs. Contact an administrator to request access." />
    </PageShell>
  ) : <Logbook tabs={tabs} />;
}

function Logbook({ tabs }: { tabs: PageTab<TabId>[] }) {
  const { user } = useAuth();
  const [tab, setTab] = useTabParam(tabs);
  return (
    <PageShell title="Shift Logbook" tabs={tabs} activeTab={tab} onTabChange={setTab}>
      {tab === "active" && (
        <ActiveShiftTab
          canSubmit={hasActionPermission(user, "Action: Submit Shift Log")}
          canDraft={hasPagePermission(user, "AIOps RCA") && hasActionPermission(user, "Action: Run RCA Analysis")}
          canGenerate={hasActionPermission(user, "Action: Generate Reports")} />
      )}
      {tab === "history" && <HistoryTab isAdmin={isAdministrator(user)} />}
    </PageShell>
  );
}
