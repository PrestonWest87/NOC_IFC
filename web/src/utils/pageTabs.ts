import {
  Bot, ClipboardList, HardDrive, KeyRound, Mail, MapPin, Network, Palette, Rss, Server, Skull, SlidersHorizontal, Truck, UserRound, Users, Waypoints,
  type LucideIcon,
} from "lucide-react";
import type { SectionGroup } from "../components/ui/SectionNav";
import type { User } from "./AuthContext";
import { getAllowedTabs, hasActionPermission, TAB_PERMISSION_MAP, type PermissionUser } from "./permissions";

const canManageEmailTemplates = (user: PermissionUser | null) => hasActionPermission(user, "email.templates.manage");

/**
 * Tab (or settings section) metadata for each page, kept out of the lazily loaded page modules so the shell's quick-open
 * palette can list and permission-filter every page's tabs without loading the pages.
 */
export interface PageTabDef<T extends string = string> {
  id: T;
  label: string;
  /** Grant id in `TAB_PERMISSION_MAP` when it differs from `id`. */
  grant?: string;
  /** Extra visibility rule, applied to administrators too. */
  when?: (user: User | null) => boolean;
  /** Settings-style pages: section group heading, icon, and danger styling. */
  group?: string;
  icon?: LucideIcon;
  danger?: boolean;
}

export interface TabSource<T extends string = string> {
  /** `TAB_PERMISSION_MAP` key whose grants gate each tab; omitted means every tab opens with the page. */
  grants?: keyof typeof TAB_PERMISSION_MAP;
  tabs: readonly PageTabDef<T>[];
}

export type TabIdOf<S> = S extends TabSource<infer T> ? T : never;

/** Identity helper that keeps each tab id as a literal type. */
const source = <T extends string>(definition: TabSource<T>) => definition;

/** The tabs a user may open: each needs its grant (administrators have all) and must pass its `when` rule. */
export function visibleTabs<T extends string>(user: User | null, { grants, tabs }: TabSource<T>): PageTabDef<T>[] {
  const allowed = grants ? new Set(getAllowedTabs(user?.permissions, grants)) : null;
  return tabs.filter(tab => (tab.when?.(user) ?? true) && (!allowed || allowed.has(tab.grant ?? tab.id)));
}

/** Group settings sections under their headings, in definition order, dropping empty groups. */
export function groupSections<T extends string>(tabs: PageTabDef<T>[]): SectionGroup<T>[] {
  return [...new Set(tabs.map(tab => tab.group))].map(label => ({ label, sections: tabs.filter(tab => tab.group === label) }));
}

export const DASHBOARD_TABS = source({
  grants: "dashboard",
  tabs: [
    { id: "operational", label: "Operational", grant: "0" },
    { id: "infrastructure", label: "Infrastructure", grant: "4" },
    { id: "global", label: "Global risk", grant: "1" },
    { id: "internal", label: "Internal risk", grant: "2" },
    { id: "brief", label: "Unified brief", grant: "3" },
  ],
});

export const THREAT_TELEMETRY_TABS = source({
  grants: "threatTelemetry",
  tabs: [
    { id: "rss", label: "RSS triage", grant: "0" },
    { id: "kev", label: "CISA KEV", grant: "1" },
    { id: "cloud", label: "Cloud services", grant: "2" },
    { id: "crime", label: "Perimeter crime", grant: "3" },
  ],
});

export const FIBER_INCIDENT_TABS = source({
  tabs: [
    { id: "active", label: "Active Incidents" },
    { id: "history", label: "Incident History" },
    { id: "companies", label: "Companies & Crew Types" },
  ],
});

export const REGIONAL_GRID_TABS = source({
  grants: "regionalGrid",
  tabs: [
    { id: "geospatial", label: "Geospatial overlay" },
    { id: "executive", label: "Executive dashboard" },
    { id: "hazard", label: "Hazard analytics" },
    { id: "matrix", label: "Location matrix" },
    { id: "alerts", label: "Weather alerts log" },
    { id: "atmos", label: "Atmos weather" },
  ],
});

export const RESOURCES_TABS = source({
  grants: "resources",
  tabs: [
    { id: "board", label: "Allocation board" },
    { id: "brief", label: "Readiness brief" },
    { id: "equipment", label: "Equipment" },
    { id: "personnel", label: "Personnel" },
  ],
});

export const AIOPS_RCA_TABS = source({
  grants: "aiopsRca",
  tabs: [
    { id: "board", label: "Active board", grant: "0" },
    { id: "patterns", label: "Predictive analytics", grant: "1" },
    { id: "global", label: "Global correlation", grant: "2" },
  ],
});

export const SHIFT_LOGBOOK_TABS = source({
  grants: "shiftLogbook",
  tabs: [
    { id: "active", label: "Active shift" },
    { id: "history", label: "History" },
  ],
});

export const REPORTING_TABS = source({
  grants: "reporting",
  tabs: [
    { id: "daily", label: "Daily Fusion" },
    { id: "builder", label: "Report builder" },
    { id: "library", label: "Shared library" },
  ],
});

export const KEYWORD_ANALYSIS_TABS = source({
  tabs: [
    { id: "overview", label: "Overview" },
    { id: "keywords", label: "Keywords" },
    { id: "categories", label: "Categories" },
    { id: "timeline", label: "Timeline" },
    { id: "matrix", label: "Cross-reference" },
  ],
});

/** Shared template defaults and signatures need their area permission, like their API. */
export const OPERATIONAL_EMAIL_TABS = source({
  tabs: [
    { id: "compose", label: "Compose" },
    { id: "scheduled", label: "Scheduled" },
    { id: "history", label: "History" },
    { id: "templates", label: "Template defaults", when: canManageEmailTemplates },
    { id: "signatures", label: "Signatures", when: canManageEmailTemplates },
  ],
});

/** Section ids match the `tab.admin.*` grants; Resource Allocation opens with `resources.settings.manage`. */
export const ADMIN_SECTIONS = source({
  grants: "settings",
  tabs: [
    { id: "facilities", label: "Facilities & sites", icon: MapPin, group: "Operations" },
    { id: "resources", label: "Resource Allocation", icon: Truck, group: "Operations" },
    { id: "email-contacts", label: "Email contacts", icon: Mail, group: "Operations" },
    { id: "network-orders", label: "Network orders & circuits", icon: Network, group: "Operations" },
    { id: "assets", label: "Internal assets", icon: Server, group: "Operations" },
    { id: "rss", label: "RSS sources", icon: Rss, group: "Operations" },
    { id: "ai-smtp", label: "AI & integrations", icon: Bot, group: "Platform & access" },
    { id: "auth", label: "Auth", icon: KeyRound, group: "Platform & access" },
    { id: "application", label: "Application settings", icon: SlidersHorizontal, group: "Platform & access" },
    // Same grant as Application settings: its API routes are under /application-settings/fiber-network-database.
    { id: "arcgis", label: "ArcGIS integration", icon: Waypoints, group: "Platform & access", grant: "application" },
    { id: "users", label: "Users & roles", icon: Users, group: "Platform & access" },
    { id: "audit-log", label: "Audit Log", icon: ClipboardList, group: "Platform & access" },
    { id: "backup", label: "Backup & restore", icon: HardDrive, group: "Platform & access" },
    { id: "danger", label: "Danger zone", icon: Skull, danger: true, group: "Platform & access" },
  ],
});

/** Personal settings, open to every signed-in user; display accounts have no recovery email. */
export const ACCOUNT_SECTIONS = source({
  tabs: [
    { id: "profile", label: "Profile", icon: UserRound, group: "Account" },
    { id: "password", label: "Password", icon: KeyRound, group: "Security" },
    { id: "recovery", label: "Recovery email", icon: Mail, group: "Security", when: user => user?.account_type !== "display" },
    { id: "appearance", label: "Appearance", icon: Palette, group: "Preferences" },
  ],
});

/** Tab sources by route path, for the quick-open palette. */
export const PAGE_TABS: Record<string, TabSource> = {
  "/": DASHBOARD_TABS,
  "/threat-telemetry": THREAT_TELEMETRY_TABS,
  "/regional-grid": REGIONAL_GRID_TABS,
  "/resources": RESOURCES_TABS,
  "/fiber-incidents": FIBER_INCIDENT_TABS,
  "/aiops-rca": AIOPS_RCA_TABS,
  "/shift-logbook": SHIFT_LOGBOOK_TABS,
  "/reporting": REPORTING_TABS,
  "/operational-email": OPERATIONAL_EMAIL_TABS,
  "/admin": ADMIN_SECTIONS,
  "/account": ACCOUNT_SECTIONS,
  "/keyword-analysis": KEYWORD_ANALYSIS_TABS,
};

/** Resolve a visible UI tab ID to its exact catalog grant, when it has a separate tab permission. */
export function tabPermissionFor(path: string, tabId: string): string | null {
  const source = PAGE_TABS[path];
  if (!source?.grants) return null;
  const tab = source.tabs.find(item => item.id === tabId);
  if (!tab) return null;
  const internalId = tab.grant ?? tab.id;
  return Object.entries(TAB_PERMISSION_MAP[source.grants]).find(([, value]) => value === internalId)?.[0] ?? null;
}
