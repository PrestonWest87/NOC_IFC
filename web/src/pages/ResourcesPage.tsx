import { useState } from "react";
import { CircleHelp, Home } from "lucide-react";
import { Button } from "../components/ui/Button";
import { PageShell } from "../components/ui/PageShell";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth } from "../utils/AuthContext";
import { RESOURCES_TABS } from "../utils/pageTabs";
import { hasActionPermission } from "../utils/permissions";
import { BoardTab } from "./resources/BoardTab";
import { BriefTab } from "./resources/BriefTab";
import { EquipmentTab, PersonnelTab } from "./resources/RecordsTabs";
import { RulesDialog } from "./resources/RulesDialog";
import { ALLOCATE, MANAGE, useResourceData } from "./resources/resources";


/** Resource Allocation: allocate generators, replacement equipment, and field techs to fiber sites, and keep their records. */
export function ResourcesPage() {
  const { user } = useAuth();
  const [tab, setTab] = useTabParam(RESOURCES_TABS.tabs);
  const data = useResourceData();
  const [showRules, setShowRules] = useState(false);
  const canEdit = hasActionPermission(user, MANAGE);
  const canAllocate = canEdit || hasActionPermission(user, ALLOCATE);

  return (
    <PageShell title="Resource Allocation" tabs={RESOURCES_TABS.tabs} activeTab={tab} onTabChange={setTab}
      actions={<span className="inline-flex items-center gap-1.5"><Home className="size-3.5" aria-hidden />Home base <span className="text-fg-secondary">{data.home}</span>
        <Button variant="ghost" size="icon-sm" icon={CircleHelp} aria-label="Resource Allocation rules" onClick={() => setShowRules(true)} /></span>}>
      {showRules && <RulesDialog home={data.home} onClose={() => setShowRules(false)} />}
      {tab === "board" && <BoardTab data={data} canAllocate={canAllocate} />}
      {tab === "brief" && <BriefTab canGenerate={canAllocate} />}
      {tab === "equipment" && <EquipmentTab data={data} canEdit={canEdit} />}
      {tab === "personnel" && <PersonnelTab data={data} canEdit={canEdit} />}
    </PageShell>
  );
}
