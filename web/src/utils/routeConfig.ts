import {
  BookOpen, ChartLine, FileText, Globe, LayoutDashboard, Mail, Map, Radio, Settings, ShieldCheck,
  type LucideIcon,
} from "lucide-react";

/** A protected workspace page: its route, backend page-permission key, nav icon, and lazy module loader. */
export interface PageRoute {
  path: string;
  page: string;
  icon: LucideIcon;
  load: () => Promise<{ default: React.ComponentType }>;
}

/** Protected workspace pages grouped as they appear in the navigation rail. */
export const NAV_GROUPS: { label: string; routes: PageRoute[] }[] = [
  {
    label: "Situational awareness",
    routes: [
      { path: "/", page: "Global Dashboards", icon: LayoutDashboard, load: () => import("../pages/DashboardPage").then(m => ({ default: m.DashboardPage })) },
      { path: "/threat-telemetry", page: "Threat Telemetry", icon: Globe, load: () => import("../pages/ThreatTelemetryPage").then(m => ({ default: m.ThreatTelemetryPage })) },
      { path: "/regional-grid", page: "Regional Grid", icon: Map, load: () => import("../pages/RegionalGridPage").then(m => ({ default: m.RegionalGridPage })) },
    ],
  },
  {
    label: "Operations",
    routes: [
      { path: "/threat-hunting", page: "Threat Hunting & IOCs", icon: ShieldCheck, load: () => import("../pages/ThreatHuntingPage").then(m => ({ default: m.ThreatHuntingPage })) },
      { path: "/aiops-rca", page: "AIOps RCA", icon: Radio, load: () => import("../pages/AiopsRcaPage").then(m => ({ default: m.AiopsRcaPage })) },
      { path: "/shift-logbook", page: "Shift Logbook", icon: BookOpen, load: () => import("../pages/ShiftLogbookPage").then(m => ({ default: m.ShiftLogbookPage })) },
      { path: "/reporting", page: "Reporting & Briefings", icon: FileText, load: () => import("../pages/ReportingPage").then(m => ({ default: m.ReportingPage })) },
      { path: "/operational-email", page: "Operational Email", icon: Mail, load: () => import("../pages/OperationalEmailPage").then(m => ({ default: m.OperationalEmailPage })) },
    ],
  },
  {
    label: "Analysis & administration",
    routes: [
      { path: "/keyword-analysis", page: "Keyword Analysis", icon: ChartLine, load: () => import("../pages/KeywordAnalysisPage").then(m => ({ default: m.KeywordAnalysisPage })) },
      { path: "/settings", page: "Settings & Admin", icon: Settings, load: () => import("../pages/SettingsPage").then(m => ({ default: m.SettingsPage })) },
    ],
  },
];

/** Every protected page, in navigation order. */
export const PAGE_ROUTES: PageRoute[] = NAV_GROUPS.flatMap(group => group.routes);

/** Map HashRouter paths to the canonical backend page-permission keys. */
export const PAGE_PERMISSION_MAP: Record<string, string> = Object.fromEntries(PAGE_ROUTES.map(r => [r.path, r.page]));

/** Reverse lookup used to route a signed-in user to an allowed workspace. */
export const PAGE_ROUTE_MAP: Record<string, string> = Object.fromEntries(PAGE_ROUTES.map(r => [r.page, r.path]));
