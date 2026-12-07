import { Mail } from "lucide-react";
import { PageShell, type PageTab } from "../components/ui/PageShell";
import { Notice, StatusDot } from "../components/ui/Badge";
import { EmptyState, Skeleton } from "../components/ui/Data";
import { useTabParam } from "../hooks/useTabParam";
import { getApiErrorMessage } from "../utils/api";
import { useAuth } from "../utils/AuthContext";
import { isAdministrator } from "../utils/permissions";
import { ComposeTab } from "./operational-email/ComposeTab";
import { HistoryTab } from "./operational-email/HistoryTab";
import { ScheduledTab } from "./operational-email/ScheduledTab";
import { SignaturesTab } from "./operational-email/SignaturesTab";
import { TemplatesTab } from "./operational-email/TemplatesTab";
import { useTemplates } from "./operational-email/email";

type TabId = "compose" | "scheduled" | "history" | "templates" | "signatures";

/** The page permission covers composing, scheduling, and history; template defaults and signatures are administrator-only. */
const TABS: PageTab<TabId>[] = [
  { id: "compose", label: "Compose" },
  { id: "scheduled", label: "Scheduled" },
  { id: "history", label: "History" },
];
const ADMIN_TABS: PageTab<TabId>[] = [
  { id: "templates", label: "Template defaults" },
  { id: "signatures", label: "Signatures" },
];

/** Operational Email: compose and schedule template-based notices, and review schedules and delivery history. */
export function OperationalEmailPage() {
  const { user } = useAuth();
  const isAdmin = isAdministrator(user);
  const tabs = isAdmin ? [...TABS, ...ADMIN_TABS] : TABS;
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
            <div hidden={tab !== "compose"}><ComposeTab isAdmin={isAdmin} /></div>
            {tab !== "compose" && (
              <div key={tab} className="animate-fade-in">
                {tab === "scheduled" && <ScheduledTab />}
                {tab === "history" && <HistoryTab />}
                {tab === "templates" && isAdmin && <TemplatesTab />}
                {tab === "signatures" && isAdmin && <SignaturesTab />}
              </div>
            )}
          </>
        )}
    </PageShell>
  );
}
