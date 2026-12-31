import { useEffect } from "react";
import { useSearchParams } from "react-router-dom";
import { ShieldOff } from "lucide-react";
import { PageShell } from "../components/ui/PageShell";
import { SectionLayout, type SectionGroup } from "../components/ui/SectionNav";
import { EmptyState } from "../components/ui/Data";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth } from "../utils/AuthContext";
import { hasActionPermission } from "../utils/permissions";
import { ADMIN_SECTIONS, groupSections, visibleTabs, type TabIdOf } from "../utils/pageTabs";
import { FacilitiesSection } from "./admin/FacilitiesSection";
import { ResourceAllocationSection } from "./admin/ResourceAllocationSection";
import { EmailContactsSection } from "./admin/EmailContactsSection";
import { NetworkOrdersSection } from "./admin/NetworkOrdersSection";
import { AssetsSection } from "./admin/AssetsSection";
import { RssSection } from "./admin/RssSection";
import { IntegrationsSection } from "./admin/IntegrationsSection";
import { AuthSection } from "./admin/AuthSection";
import { ApplicationSection } from "./admin/ApplicationSection";
import { ArcgisIntegrationSection } from "./admin/ArcgisIntegrationSection";
import { UsersSection } from "./admin/UsersSection";
import { BackupSection } from "./admin/BackupSection";
import { AuditLogSection } from "./admin/AuditLogSection";
import { RESTORE_ID_KEY } from "./admin/restoreId";
import { DangerSection } from "./admin/DangerSection";

type SectionId = TabIdOf<typeof ADMIN_SECTIONS>;

/**
 * Administration: reference data, platform configuration, access, and recovery. Each section is shown for its
 * `Tab: Settings -> ...` grant (administrators see all); edits inside a section need further grants, and the API
 * enforces every one.
 */
export function AdminPage() {
  const { user } = useAuth();
  const groups = groupSections(visibleTabs(user, ADMIN_SECTIONS));

  return (
    <PageShell title="Administration">
      {groups.length === 0 ? (
        <EmptyState icon={ShieldOff} title="No admin sections" description="You don't currently have access to any administration sections. Personal settings are under Account settings in the sidebar." />
      ) : (
        <Sections groups={groups} />
      )}
    </PageShell>
  );
}

// Editing inside each section needs that section's area permission, matching the API.
function Sections({ groups }: { groups: SectionGroup<SectionId>[] }) {
  const { user } = useAuth();
  const can = (permission: string) => hasActionPermission(user, permission);
  const [section, setSection] = useTabParam(groups.flatMap(group => group.sections));
  const [params] = useSearchParams();
  const canOpenBackup = groups.some(group => group.sections.some(item => item.id === "backup"));

  // Reopen Backup & restore when a restore started earlier is still being tracked and no section was requested.
  useEffect(() => {
    if (can("backup.manage") && canOpenBackup && !params.get("tab") && localStorage.getItem(RESTORE_ID_KEY)) setSection("backup");
    // Runs once on entry; later section changes come from the operator.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <SectionLayout label="Administration sections" groups={groups} active={section} onChange={setSection}>
      {section === "facilities" && <FacilitiesSection canEdit={can("settings.facilities.manage")} />}
      {section === "resources" && can("resources.settings.manage") && <ResourceAllocationSection canImport={can("page.resources") && can("resources.manage")} />}
      {section === "email-contacts" && <EmailContactsSection canManage={can("settings.email-contacts.manage")} />}
      {section === "network-orders" && <NetworkOrdersSection canManage={can("settings.network-orders.manage")} />}
      {section === "assets" && <AssetsSection canManage={can("settings.assets.manage")} />}
      {section === "rss" && <RssSection canManage={can("settings.rss.manage")} />}
      {section === "ai-smtp" && <IntegrationsSection readOnly={!can("settings.ai-smtp.manage")} />}
      {section === "auth" && <AuthSection canManage={can("settings.auth.manage")} />}
      {section === "application" && <ApplicationSection user={user} />}
      {section === "arcgis" && <ArcgisIntegrationSection user={user} />}
      {section === "users" && <UsersSection user={user} />}
      {section === "audit-log" && <AuditLogSection />}
      {section === "backup" && <BackupSection canManage={can("backup.manage")} />}
      {section === "danger" && <DangerSection canExecute={can("danger-zone.execute")} canClearAiops={can("aiops.data.clear")} />}
    </SectionLayout>
  );
}
