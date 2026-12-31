import { useState } from "react";
import { CircleHelp, Home, ShieldOff } from "lucide-react";
import { Button } from "../components/ui/Button";
import { PageShell, type PageTab } from "../components/ui/PageShell";
import { EmptyState } from "../components/ui/Data";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth } from "../utils/AuthContext";
import { RESOURCES_TABS, visibleTabs, type TabIdOf } from "../utils/pageTabs";
import { hasActionPermission } from "../utils/permissions";
import { BoardTab } from "./resources/BoardTab";
import { BriefTab } from "./resources/BriefTab";
import { EquipmentTab, PersonnelTab } from "./resources/RecordsTabs";
import { RulesDialog } from "./resources/RulesDialog";
import { ALLOCATE, MANAGE, useResourceData } from "./resources/resources";


type TabId = TabIdOf<typeof RESOURCES_TABS>;

/**
 * Resource Allocation: allocate generators, replacement equipment, and field techs to fiber sites, and keep their records.
 * Each tab needs its `Tab: Resource Allocation -> ...` grant; actions need their own grants, and the server enforces all of them.
 */
export function ResourcesPage() {
  const { user } = useAuth();
  const tabs = visibleTabs(user, RESOURCES_TABS);
  return tabs.length === 0 ? (
    <PageShell title="Resource Allocation">
      <EmptyState icon={ShieldOff} title="No Resource Allocation tabs" description="You don't currently have access to any Resource Allocation tabs. Ask an administrator to review your permissions." />
    </PageShell>
  ) : <Resources tabs={tabs} />;
}

function Resources({ tabs }: { tabs: PageTab<TabId>[] }) {
  const { user } = useAuth();
  const [tab, setTab] = useTabParam(tabs);
  // The board and both record tabs share sites, equipment, and techs; the readiness brief needs none of them.
  const records = tabs.some(entry => entry.id !== "brief");
  const data = useResourceData(records);
  const [showRules, setShowRules] = useState(false);
  const canEdit = hasActionPermission(user, MANAGE);
  const canAllocate = canEdit || hasActionPermission(user, ALLOCATE);

  return (
    <PageShell title="Resource Allocation" tabs={tabs} activeTab={tab} onTabChange={setTab}
      actions={<span className="inline-flex items-center gap-1.5"><Home className="size-3.5" aria-hidden />Home base <span className="text-fg-secondary">{data.home}</span>
        {/* The rules endpoint needs a board or record tab, like the records themselves. */}
        {records && <Button variant="ghost" size="icon-sm" icon={CircleHelp} aria-label="Resource Allocation rules" onClick={() => setShowRules(true)} />}</span>}>
      {showRules && <RulesDialog home={data.home} onClose={() => setShowRules(false)} />}
      {tab === "board" && <BoardTab data={data} canAllocate={canAllocate} />}
      {tab === "brief" && <BriefTab canGenerate={hasActionPermission(user, "reports.generate")} />}
      {tab === "equipment" && <EquipmentTab data={data} canEdit={canEdit} />}
      {tab === "personnel" && <PersonnelTab data={data} canEdit={canEdit} />}
    </PageShell>
  );
}
