import { ShieldOff } from "lucide-react";
import { PageShell, type PageTab } from "../components/ui/PageShell";
import { EmptyState } from "../components/ui/Data";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth } from "../utils/AuthContext";
import { hasActionPermission } from "../utils/permissions";
import { THREAT_HUNTING_TABS, visibleTabs, type TabIdOf } from "../utils/pageTabs";
import { IocTab } from "./threat-hunting/IocTab";
import { HuntTab } from "./threat-hunting/HuntTab";
import { SiemTab } from "./threat-hunting/SiemTab";

type TabId = TabIdOf<typeof THREAT_HUNTING_TABS>;

/** Threat Hunting & IOCs: extracted indicators, intelligence hunts with detection templates, and Elastic SIEM triage. */
export function ThreatHuntingPage() {
  const { user } = useAuth();
  const tabs = visibleTabs(user, THREAT_HUNTING_TABS);

  return tabs.length === 0 ? (
    <PageShell title="Threat Hunting & IOCs">
      <EmptyState icon={ShieldOff} title="No hunting tabs" description="Your role does not include any Threat Hunting tabs. Contact an administrator to request access." />
    </PageShell>
  ) : <Hunting tabs={tabs} />;
}

function Hunting({ tabs }: { tabs: PageTab<TabId>[] }) {
  const { user } = useAuth();
  const [tab, setTab] = useTabParam(tabs);
  return (
    <PageShell title="Threat Hunting & IOCs"
      tabs={tabs} activeTab={tab} onTabChange={setTab} width="full">
      {tab === "ioc" && <IocTab />}
      {tab === "hunt" && <HuntTab />}
      {tab === "siem" && (
        <SiemTab canSync={hasActionPermission(user, "Action: Manually Sync Data")} canTriage={hasActionPermission(user, "Action: Trigger AI Functions")} />
      )}
    </PageShell>
  );
}
