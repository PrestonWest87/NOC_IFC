import { Home } from "lucide-react";
import { PageShell, type PageTab } from "../components/ui/PageShell";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth } from "../utils/AuthContext";
import { hasActionPermission } from "../utils/permissions";
import { BoardTab } from "./resources/BoardTab";
import { BriefTab } from "./resources/BriefTab";
import { EquipmentTab, PersonnelTab } from "./resources/RecordsTabs";
import { ALLOCATE, MANAGE, useResourceData } from "./resources/resources";

type TabId = "board" | "brief" | "equipment" | "personnel";

const TABS: PageTab<TabId>[] = [
  { id: "board", label: "Allocation board" },
  { id: "brief", label: "Readiness brief" },
  { id: "equipment", label: "Equipment" },
  { id: "personnel", label: "Personnel" },
];

/** Resource Allocation: allocate generators, replacement equipment, and field techs to fiber sites, and keep their records. */
export function ResourcesPage() {
  const { user } = useAuth();
  const [tab, setTab] = useTabParam(TABS);
  const data = useResourceData();
  const canEdit = hasActionPermission(user, MANAGE);
  const canAllocate = canEdit || hasActionPermission(user, ALLOCATE);

  return (
    <PageShell title="Resource Allocation" tabs={TABS} activeTab={tab} onTabChange={setTab}
      actions={<span className="inline-flex items-center gap-1.5"><Home className="size-3.5" aria-hidden />Home base <span className="text-fg-secondary">{data.home}</span></span>}>
      {tab === "board" && <BoardTab data={data} canAllocate={canAllocate} />}
      {tab === "brief" && <BriefTab canGenerate={canAllocate} />}
      {tab === "equipment" && <EquipmentTab data={data} canEdit={canEdit} />}
      {tab === "personnel" && <PersonnelTab data={data} canEdit={canEdit} />}
    </PageShell>
  );
}
