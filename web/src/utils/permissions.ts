/** Mirror backend tab grant keys to each React workspace's internal tab value. */
export const TAB_PERMISSION_MAP: Record<string, Record<string, string>> = {
  dashboard: {
    "Tab: Dashboards -> Operational": "0",
    "Tab: Dashboards -> Global Risk": "1",
    "Tab: Dashboards -> Internal Risk": "2",
    "Tab: Dashboards -> Unified Brief": "3",
  },
  threatTelemetry: {
    "Tab: Threat Telemetry -> RSS Triage": "0",
    "Tab: Threat Telemetry -> CISA KEV": "1",
    "Tab: Threat Telemetry -> Cloud Services": "2",
    "Tab: Threat Telemetry -> Perimeter Crime": "3",
  },
  regionalGrid: {
    "Tab: Regional Grid -> Geospatial Map": "geospatial",
    "Tab: Regional Grid -> Executive Dash": "executive",
    "Tab: Regional Grid -> Hazard Analytics": "hazard",
    "Tab: Regional Grid -> Location Matrix": "matrix",
    "Tab: Regional Grid -> Weather Alerts Log": "alerts",
    "Tab: Regional Grid -> Atmos Weather": "atmos",
  },
  threatHunting: {
    "Tab: Threat Hunting -> Global IOC Matrix": "ioc",
    "Tab: Threat Hunting -> Deep Hunt Builder": "hunt",
    "Tab: Reporting -> Elastic SIEM Report": "siem",
  },
  aiopsRca: {
    "Tab: AIOps RCA -> Active Board": "0",
    "Tab: AIOps RCA -> Predictive Analytics": "1",
    "Tab: AIOps RCA -> Global Correlation": "2",
  },
  shiftLogbook: {
    "Tab: Shift Log -> Active Shift": "active",
    "Tab: Shift Log -> History": "history",
  },
  reporting: {
    "Tab: Reporting -> Daily Fusion": "daily",
    "Tab: Reporting -> Report Builder": "builder",
    "Tab: Reporting -> Shared Library": "library",
  },
  settings: {
    "Tab: Settings -> Facility Locations": "facilities",
    "Tab: Settings -> Email Contacts": "email-contacts",
    "Tab: Settings -> Network Orders & Circuits": "network-orders",
    "Tab: Settings -> Internal Assets": "assets",
    "Tab: Settings -> RSS Sources": "rss",
    "Tab: Settings -> AI & SMTP": "ai-smtp",
    "Tab: Settings -> Application Settings": "application",
    "Tab: Settings -> Users & Roles": "users",
    "Tab: Settings -> Audit Log": "audit-log",
    "Tab: Settings -> Backup & Restore": "backup",
    "Tab: Settings -> Danger Zone": "danger",
  },
  keywordAnalysis: {},
};

/** Minimal user fields consumed by frontend page/tab visibility checks. */
export interface PermissionUser {
  role?: string;
  allowed_pages?: string[];
  allowed_actions?: string[];
}

/** Match the backend administrator role-name override. */
export function isAdministrator(user: PermissionUser | null | undefined): boolean {
  return ["admin", "administrator"].includes(String(user?.role || "").toLowerCase());
}

/** Return whether the user has a page grant or the administrator override. */
export function hasPagePermission(user: PermissionUser | null | undefined, page: string): boolean {
  return isAdministrator(user) || Boolean(user?.allowed_pages?.includes(page));
}

/** Return whether the user has an action/tab grant or the administrator override. */
export function hasActionPermission(user: PermissionUser | null | undefined, action: string): boolean {
  return isAdministrator(user) || Boolean(user?.allowed_actions?.includes(action));
}

/** Map granted tab strings to the component keys for one workspace. */
export function getAllowedTabs(
  allowedActions: string[] | undefined,
  pageKey: keyof typeof TAB_PERMISSION_MAP
): string[] {
  const map = TAB_PERMISSION_MAP[pageKey];
  if (!allowedActions || allowedActions.length === 0) return [];
  return Object.entries(map)
    .filter(([action]) => allowedActions.includes(action))
    .map(([, tabKey]) => tabKey);
}

/** Admin is shown to users with the Settings & Admin page grant and at least one admin section. */
export function canOpenAdmin(user: PermissionUser | null | undefined): boolean {
  return hasPagePermission(user, "Settings & Admin")
    && (isAdministrator(user) || getAllowedTabs(user?.allowed_actions, "settings").length > 0);
}
