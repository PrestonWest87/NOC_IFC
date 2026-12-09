import { useEffect } from "react";
import { useSearchParams } from "react-router-dom";
import { ShieldOff } from "lucide-react";
import { PageShell } from "../components/ui/PageShell";
import { SectionLayout, type SectionGroup } from "../components/ui/SectionNav";
import { EmptyState } from "../components/ui/Data";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth } from "../utils/AuthContext";
import { isAdministrator } from "../utils/permissions";
import { ADMIN_SECTIONS, groupSections, visibleTabs, type TabIdOf } from "../utils/pageTabs";
import { FacilitiesSection } from "./admin/FacilitiesSection";
import { ResourceAllocationSection } from "./admin/ResourceAllocationSection";
import { EmailContactsSection } from "./admin/EmailContactsSection";
import { NetworkOrdersSection } from "./admin/NetworkOrdersSection";
import { AssetsSection } from "./admin/AssetsSection";
import { RssSection } from "./admin/RssSection";
import { IntegrationsSection } from "./admin/IntegrationsSection";
import { ApplicationSection } from "./admin/ApplicationSection";
import { UsersSection } from "./admin/UsersSection";
import { BackupSection } from "./admin/BackupSection";
import { AuditLogSection } from "./admin/AuditLogSection";
import { RESTORE_ID_KEY } from "./admin/restoreId";
import { DangerSection } from "./admin/DangerSection";
import { RetentionSection } from "./admin/RetentionSection";

type SectionId = TabIdOf<typeof ADMIN_SECTIONS>;

/**
 * Administration: reference data, platform configuration, access, and recovery. Each section is shown for its
 * `Tab: Settings -> ...` grant (administrators see all); edits inside a section need further grants, and the API
 * enforces every one.
 */
export function AdminPage() {
  const { user } = useAuth();
  const isAdmin = isAdministrator(user);
  const groups = groupSections(visibleTabs(user, ADMIN_SECTIONS));

  return (
    <PageShell title="Administration">
      {groups.length === 0 ? (
        <EmptyState icon={ShieldOff} title="No admin sections" description="Your role does not include any admin sections. Personal settings are under Account settings in the sidebar." />
      ) : (
        <Sections groups={groups} isAdmin={isAdmin} />
      )}
    </PageShell>
  );
}

function Sections({ groups, isAdmin }: { groups: SectionGroup<SectionId>[]; isAdmin: boolean }) {
  const { user } = useAuth();
  const [section, setSection] = useTabParam(groups.flatMap(group => group.sections));
  const [params] = useSearchParams();
  const canOpenBackup = groups.some(group => group.sections.some(item => item.id === "backup"));

  // Reopen Backup & restore when a restore started earlier is still being tracked and no section was requested.
  useEffect(() => {
    if (isAdmin && canOpenBackup && !params.get("tab") && localStorage.getItem(RESTORE_ID_KEY)) setSection("backup");
    // Runs once on entry; later section changes come from the operator.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <SectionLayout label="Administration sections" groups={groups} active={section} onChange={setSection}>
      {section === "facilities" && <FacilitiesSection canEdit={isAdmin} />}
      {section === "resources" && isAdmin && <ResourceAllocationSection />}
      {section === "email-contacts" && <EmailContactsSection canManage={isAdmin} />}
      {section === "network-orders" && <NetworkOrdersSection canManage={isAdmin} />}
      {section === "assets" && <AssetsSection canManage={isAdmin} />}
      {section === "rss" && <RssSection canManage={isAdmin} />}
      {section === "ai-smtp" && <IntegrationsSection readOnly={!isAdmin} />}
      {section === "application" && <ApplicationSection user={user} />}
      {section === "users" && <UsersSection user={user} />}
      {section === "audit-log" && <AuditLogSection />}
      {section === "retention" && <RetentionSection />}
      {section === "backup" && <BackupSection isAdmin={isAdmin} />}
      {section === "danger" && <DangerSection isAdmin={isAdmin} />}
    </SectionLayout>
  );
}
