/** Map HashRouter paths to the canonical backend page-permission keys. */
export const PAGE_PERMISSION_MAP: Record<string, string> = {
  "/": "Global Dashboards",
  "/threat-telemetry": "Threat Telemetry",
  "/regional-grid": "Regional Grid",
  "/threat-hunting": "Threat Hunting & IOCs",
  "/aiops-rca": "AIOps RCA",
  "/shift-logbook": "Shift Logbook",
  "/reporting": "Reporting & Briefings",
  "/operational-email": "Operational Email",
  "/resources": "Resource Management",
  "/settings": "Settings & Admin",
  "/keyword-analysis": "Keyword Analysis",
};

/** Reverse lookup used to route a signed-in user to an allowed workspace. */
export const PAGE_ROUTE_MAP: Record<string, string> = Object.fromEntries(
  Object.entries(PAGE_PERMISSION_MAP).map(([k, v]) => [v, k])
);
