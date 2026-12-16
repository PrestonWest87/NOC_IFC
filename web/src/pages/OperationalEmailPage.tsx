import { Mail } from "lucide-react";
import { PageShell } from "../components/ui/PageShell";
import { Notice, StatusDot } from "../components/ui/Badge";
import { EmptyState, Skeleton } from "../components/ui/Data";
import { useTabParam } from "../hooks/useTabParam";
import { getApiErrorMessage } from "../utils/api";
import { useAuth } from "../utils/AuthContext";
import { OPERATIONAL_EMAIL_TABS, visibleTabs } from "../utils/pageTabs";
import { hasActionPermission } from "../utils/permissions";
import { ComposeTab } from "./operational-email/ComposeTab";
import { HistoryTab } from "./operational-email/HistoryTab";
import { ScheduledTab } from "./operational-email/ScheduledTab";
import { SignaturesTab } from "./operational-email/SignaturesTab";
import { TemplatesTab } from "./operational-email/TemplatesTab";
import { useTemplates } from "./operational-email/email";

/** Operational Email: compose and schedule template-based notices, and review schedules and delivery history. */
export function OperationalEmailPage() {
  const { user } = useAuth();
  const canManageTemplates = hasActionPermission(user, "email.templates.manage");
  const tabs = visibleTabs(user, OPERATIONAL_EMAIL_TABS);
  const [tab, setTab] = useTabParam(tabs);
  const catalog = useTemplates();

  const sender = catalog.data && (
    <span className="inline-flex items-center gap-3">
      <span>From <span className="text-fg-secondary">{catalog.data.sender_address || "not configured"}</span></span>
      {!catalog.data.smtp_enabled && <StatusDot tone="warning">SMTP disabled</StatusDot>}
    </span>
  );

  return (
    <PageShell title="Operational Email" tabs={tabs} activeTab={tab} onTabChange={setTab} actions={sender} keepMounted>
      {catalog.isLoading ? <Skeleton className="h-96" />
        : catalog.isError ? <Notice tone="danger">{getApiErrorMessage(catalog.error, "Operational email templates could not be loaded.")}</Notice>
        : !catalog.data?.templates.length ? <EmptyState icon={Mail} title="No templates available" description="The server returned no Operational Email templates." />
        : (
          <>
            {/* Compose stays mounted (hidden) so an unsent draft survives a look at the other tabs. */}
            <div hidden={tab !== "compose"}><ComposeTab canManageTemplates={canManageTemplates} canSend={hasActionPermission(user, "email.operational.send")}
              canSchedule={hasActionPermission(user, "email.operational.schedule")} /></div>
            {tab !== "compose" && (
              <div key={tab} className="animate-fade-in">
                {tab === "scheduled" && <ScheduledTab canCancel={hasActionPermission(user, "email.operational.schedule")} />}
                {tab === "history" && <HistoryTab />}
                {tab === "templates" && canManageTemplates && <TemplatesTab />}
                {tab === "signatures" && canManageTemplates && <SignaturesTab />}
              </div>
            )}
          </>
        )}
    </PageShell>
  );
}
