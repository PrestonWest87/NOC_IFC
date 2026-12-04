import { ShieldOff } from "lucide-react";
import { PageShell, type PageTab } from "../components/ui/PageShell";
import { EmptyState } from "../components/ui/Data";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth } from "../utils/AuthContext";
import { getAllowedTabs, hasActionPermission, isAdministrator } from "../utils/permissions";
import { IocTab } from "./threat-hunting/IocTab";
import { HuntTab } from "./threat-hunting/HuntTab";
import { SiemTab } from "./threat-hunting/SiemTab";

type TabId = "ioc" | "hunt" | "siem";

/** Tab ids double as grant ids in utils/permissions (the SIEM tab uses `Tab: Reporting -> Elastic SIEM Report`). */
const TABS: PageTab<TabId>[] = [
  { id: "ioc", label: "Global IOC matrix" },
  { id: "hunt", label: "Deep hunt" },
  { id: "siem", label: "Elastic SIEM" },
];
const EYEBROW = "Detection · Indicator workflow";

/** Threat Hunting & IOCs: extracted indicators, intelligence hunts with detection templates, and Elastic SIEM triage. */
export function ThreatHuntingPage() {
  const { user } = useAuth();
  const allowed = new Set(getAllowedTabs(user?.allowed_actions, "threatHunting"));
  const tabs = TABS.filter(tab => isAdministrator(user) || allowed.has(tab.id));

  return tabs.length === 0 ? (
    <PageShell eyebrow={EYEBROW} title="Threat Hunting & IOCs">
      <EmptyState icon={ShieldOff} title="No hunting tabs" description="Your role does not include any Threat Hunting tabs. Contact an administrator to request access." />
    </PageShell>
  ) : <Hunting tabs={tabs} />;
}

function Hunting({ tabs }: { tabs: PageTab<TabId>[] }) {
  const { user } = useAuth();
  const [tab, setTab] = useTabParam(tabs);
  return (
    <PageShell eyebrow={EYEBROW} title="Threat Hunting & IOCs" description="Inspect indicators, their source context, and the detection work they drive."
      tabs={tabs} activeTab={tab} onTabChange={setTab} width="full">
      {tab === "ioc" && <IocTab />}
      {tab === "hunt" && <HuntTab />}
      {tab === "siem" && (
        <SiemTab canSync={hasActionPermission(user, "Action: Manually Sync Data")} canTriage={hasActionPermission(user, "Action: Trigger AI Functions")} />
      )}
    </PageShell>
  );
}
