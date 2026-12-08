import { Home } from "lucide-react";
import { PageShell } from "../components/ui/PageShell";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth } from "../utils/AuthContext";
import { RESOURCES_TABS } from "../utils/pageTabs";
import { hasActionPermission } from "../utils/permissions";
import { BoardTab } from "./resources/BoardTab";
import { BriefTab } from "./resources/BriefTab";
import { EquipmentTab, PersonnelTab } from "./resources/RecordsTabs";
import { ALLOCATE, MANAGE, useResourceData } from "./resources/resources";


/** Resource Allocation: allocate generators, replacement equipment, and field techs to fiber sites, and keep their records. */
export function ResourcesPage() {
  const { user } = useAuth();
  const [tab, setTab] = useTabParam(RESOURCES_TABS.tabs);
  const data = useResourceData();
  const canEdit = hasActionPermission(user, MANAGE);
  const canAllocate = canEdit || hasActionPermission(user, ALLOCATE);

  return (
    <PageShell title="Resource Allocation" tabs={RESOURCES_TABS.tabs} activeTab={tab} onTabChange={setTab}
      actions={<span className="inline-flex items-center gap-1.5"><Home className="size-3.5" aria-hidden />Home base <span className="text-fg-secondary">{data.home}</span></span>}>
      {tab === "board" && <BoardTab data={data} canAllocate={canAllocate} />}
      {tab === "brief" && <BriefTab canGenerate={canAllocate} />}
      {tab === "equipment" && <EquipmentTab data={data} canEdit={canEdit} />}
      {tab === "personnel" && <PersonnelTab data={data} canEdit={canEdit} />}
    </PageShell>
  );
}
