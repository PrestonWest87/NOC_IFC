/** Map backend tab permission IDs to each React workspace's internal tab value. */
export const TAB_PERMISSION_MAP: Record<string, Record<string, string>> = {
  dashboard: {
    "tab.dashboards.operational": "0",
    "tab.dashboards.global-risk": "1",
    "tab.dashboards.internal-risk": "2",
    "tab.dashboards.unified-brief": "3",
    "tab.dashboards.infrastructure": "4",
  },
  threatTelemetry: {
    "tab.threat-telemetry.rss": "0",
    "tab.threat-telemetry.cisa-kev": "1",
    "tab.threat-telemetry.cloud": "2",
    "tab.threat-telemetry.crime": "3",
  },
  regionalGrid: {
    "tab.regional-grid.geospatial": "geospatial",
    "tab.regional-grid.executive": "executive",
    "tab.regional-grid.hazard": "hazard",
    "tab.regional-grid.matrix": "matrix",
    "tab.regional-grid.alerts": "alerts",
    "tab.regional-grid.atmos": "atmos",
  },
  threatHunting: {
    "tab.threat-hunting.ioc": "ioc",
    "tab.threat-hunting.hunt": "hunt",
    "tab.threat-hunting.siem": "siem",
  },
  aiopsRca: {
    "tab.aiops-rca.board": "0",
    "tab.aiops-rca.predictive": "1",
    "tab.aiops-rca.correlation": "2",
  },
  shiftLogbook: {
    "tab.shift-logbook.active": "active",
    "tab.shift-logbook.history": "history",
  },
  resources: {
    "tab.resources.board": "board",
    "tab.resources.brief": "brief",
    "tab.resources.equipment": "equipment",
    "tab.resources.personnel": "personnel",
  },
  reporting: {
    "tab.reporting.daily-fusion": "daily",
    "tab.reporting.builder": "builder",
    "tab.reporting.library": "library",
  },
  settings: {
    "tab.admin.facilities": "facilities",
    "tab.admin.email-contacts": "email-contacts",
    "tab.admin.network-orders": "network-orders",
    "tab.admin.assets": "assets",
    "tab.admin.rss": "rss",
    "tab.admin.ai-smtp": "ai-smtp",
    "tab.admin.application": "application",
    "tab.admin.users": "users",
    "tab.admin.audit-log": "audit-log",
    "tab.admin.backup": "backup",
    "tab.admin.danger": "danger",
    // Not a catalog tab: the Resource Allocation settings section opens with its area permission.
    "resources.settings.manage": "resources",
  },
  keywordAnalysis: {},
};

/** Page labels (as used in routes, titles, and audit records) mapped to their permission IDs. */
export const PAGE_PERMISSION_IDS: Record<string, string> = {
  "Global Dashboards": "page.dashboards",
  "Threat Telemetry": "page.threat-telemetry",
  "Regional Grid": "page.regional-grid",
  "Threat Hunting & IOCs": "page.threat-hunting",
  "AIOps RCA": "page.aiops-rca",
  "Shift Logbook": "page.shift-logbook",
  "Reporting & Briefings": "page.reporting",
  "Operational Email": "page.operational-email",
  "Resource Allocation": "page.resources",
  "Fiber Incident Console": "page.fiber-incidents",
  "Settings & Admin": "page.admin",
  "Keyword Analysis": "page.keyword-analysis",
};

/** Minimal user fields consumed by frontend visibility checks; the server stays authoritative. */
export interface PermissionUser {
  roles?: string[];
  permissions?: string[];
}

/** Full administrative access is a permission; the server expands it to every permission ID. */
export function isAdministrator(user: PermissionUser | null | undefined): boolean {
  return Boolean(user?.permissions?.includes("system.admin"));
}

/** Return whether the user holds the page permission for a page label (or a page ID). */
export function hasPagePermission(user: PermissionUser | null | undefined, page: string): boolean {
  return hasActionPermission(user, PAGE_PERMISSION_IDS[page] ?? page);
}

/** Return whether the user holds a permission ID. */
export function hasActionPermission(user: PermissionUser | null | undefined, permission: string): boolean {
  return Boolean(user?.permissions?.includes(permission));
}

/** Map granted permission IDs to the component keys for one workspace. */
export function getAllowedTabs(
  permissions: string[] | undefined,
  pageKey: keyof typeof TAB_PERMISSION_MAP
): string[] {
  const map = TAB_PERMISSION_MAP[pageKey];
  if (!permissions || permissions.length === 0) return [];
  return Object.entries(map)
    .filter(([permission]) => permissions.includes(permission))
    .map(([, tabKey]) => tabKey);
}

/** Admin is shown to users with the Settings & Admin page and at least one admin section. */
export function canOpenAdmin(user: PermissionUser | null | undefined): boolean {
  return hasPagePermission(user, "Settings & Admin") && getAllowedTabs(user?.permissions, "settings").length > 0;
}
