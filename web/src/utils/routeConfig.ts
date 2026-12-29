import {
  BookOpen, Boxes, Cable, ChartLine, FileText, Globe, LayoutDashboard, Mail, Map, Radio, Settings, ShieldCheck,
  type LucideIcon,
} from "lucide-react";

import { canOpenAdmin, hasPagePermission, type PermissionUser } from "./permissions";
import type { BrandingDepartmentKey, BrandingModuleKey } from "./branding";

/** A protected workspace page: its route, backend page-permission key, nav icon, and lazy module loader. */
export interface PageRoute {
  path: string;
  /** Backend page-permission key. */
  page: string;
  /** Navigation and header label, when it differs from the permission key. */
  label?: string;
  /** Stable branding key for the visible module label and icon. */
  brandingKey: BrandingModuleKey;
  /** Extra condition for showing the page in navigation, beyond the page grant. */
  visible?: (user: PermissionUser | null) => boolean;
  icon: LucideIcon;
  load: () => Promise<{ default: React.ComponentType }>;
}

/** Protected workspace pages grouped as they appear in the navigation rail. */
export const NAV_GROUPS: { label: string; brandingKey: BrandingDepartmentKey; routes: PageRoute[] }[] = [
  {
    label: "Situational awareness",
    brandingKey: "situational_awareness",
    routes: [
      { path: "/", page: "Global Dashboards", brandingKey: "dashboard", icon: LayoutDashboard, load: () => import("../pages/DashboardPage").then(m => ({ default: m.DashboardPage })) },
      { path: "/threat-telemetry", page: "Threat Telemetry", brandingKey: "threat_telemetry", icon: Globe, load: () => import("../pages/ThreatTelemetryPage").then(m => ({ default: m.ThreatTelemetryPage })) },
      { path: "/regional-grid", page: "Regional Grid", brandingKey: "regional_grid", icon: Map, load: () => import("../pages/RegionalGridPage").then(m => ({ default: m.RegionalGridPage })) },
      { path: "/resources", page: "Resource Allocation", brandingKey: "resources", icon: Boxes, load: () => import("../pages/ResourcesPage").then(m => ({ default: m.ResourcesPage })) },
    ],
  },
  {
    label: "Operations",
    brandingKey: "operations",
    routes: [
      { path: "/threat-hunting", page: "Threat Hunting & IOCs", brandingKey: "threat_hunting", icon: ShieldCheck, load: () => import("../pages/ThreatHuntingPage").then(m => ({ default: m.ThreatHuntingPage })) },
      { path: "/aiops-rca", page: "AIOps RCA", brandingKey: "aiops_rca", icon: Radio, load: () => import("../pages/AiopsRcaPage").then(m => ({ default: m.AiopsRcaPage })) },
      { path: "/fiber-incidents", page: "Fiber Incident Console", brandingKey: "fiber_incidents", icon: Cable, load: () => import("../pages/FiberIncidentPage").then(m => ({ default: m.FiberIncidentPage })) },
      { path: "/shift-logbook", page: "Shift Logbook", brandingKey: "shift_logbook", icon: BookOpen, load: () => import("../pages/ShiftLogbookPage").then(m => ({ default: m.ShiftLogbookPage })) },
      { path: "/reporting", page: "Reporting & Briefings", brandingKey: "reporting", icon: FileText, load: () => import("../pages/ReportingPage").then(m => ({ default: m.ReportingPage })) },
      { path: "/operational-email", page: "Operational Email", brandingKey: "operational_email", icon: Mail, load: () => import("../pages/OperationalEmailPage").then(m => ({ default: m.OperationalEmailPage })) },
    ],
  },
  {
    label: "Analysis & administration",
    brandingKey: "analysis_administration",
    routes: [
      { path: "/keyword-analysis", page: "Keyword Analysis", brandingKey: "keyword_analysis", icon: ChartLine, load: () => import("../pages/KeywordAnalysisPage").then(m => ({ default: m.KeywordAnalysisPage })) },
      { path: "/admin", page: "Settings & Admin", brandingKey: "administration", label: "Administration", icon: Settings, visible: canOpenAdmin, load: () => import("../pages/AdminPage").then(m => ({ default: m.AdminPage })) },
    ],
  },
];

/** Every protected page, in navigation order. */
export const PAGE_ROUTES: PageRoute[] = NAV_GROUPS.flatMap(group => group.routes);

/** Map HashRouter paths to the canonical backend page-permission keys. */
export const PAGE_PERMISSION_MAP: Record<string, string> = Object.fromEntries(PAGE_ROUTES.map(r => [r.path, r.page]));

/** Personal account settings, open to every signed-in user and reached from the sidebar user card. */
export const ACCOUNT_PATH = "/account";

/** Header title for each route. */
export const ROUTE_TITLES: Record<string, string> = {
  ...Object.fromEntries(PAGE_ROUTES.map(r => [r.path, r.label ?? r.page])),
  [ACCOUNT_PATH]: "Account settings",
  "/ui-kit": "UI kit",
};

/** Reverse lookup used to route a signed-in user to an allowed workspace. */
export const PAGE_ROUTE_MAP: Record<string, string> = Object.fromEntries(PAGE_ROUTES.map(r => [r.page, r.path]));

/** Where a signed-in user starts: the first granted page in navigation order, or personal settings without any page. */
export function homePath(user: PermissionUser | null | undefined): string {
  const accessUser = user ?? null;
  return PAGE_ROUTES.find(route =>
    hasPagePermission(accessUser, route.page) && (route.visible?.(accessUser) ?? true))?.path ?? ACCOUNT_PATH;
}
