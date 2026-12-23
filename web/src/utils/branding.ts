import { useQuery } from "@tanstack/react-query";
import {
  BookOpen, Boxes, Cable, ChartLine, FileText, Globe, LayoutDashboard, Mail, Map, Network, Radio, Server, Settings, ShieldCheck,
  type LucideIcon,
} from "lucide-react";
import api from "./api";

export const BRANDING_QUERY_KEY = ["system-branding"] as const;

export const BRANDING_DEPARTMENTS = [
  { key: "situational_awareness", label: "Situational awareness" },
  { key: "operations", label: "Operations" },
  { key: "analysis_administration", label: "Analysis & administration" },
] as const;

export const BRANDING_MODULES = [
  { key: "dashboard", label: "Global Dashboards", icon: "layout-dashboard" },
  { key: "threat_telemetry", label: "Threat Telemetry", icon: "globe" },
  { key: "regional_grid", label: "Regional Grid", icon: "map" },
  { key: "resources", label: "Resource Allocation", icon: "boxes" },
  { key: "threat_hunting", label: "Threat Hunting & IOCs", icon: "shield-check" },
  { key: "aiops_rca", label: "AIOps RCA", icon: "radio" },
  { key: "fiber_incidents", label: "Fiber Incident Console", icon: "cable" },
  { key: "shift_logbook", label: "Shift Logbook", icon: "book-open" },
  { key: "reporting", label: "Reporting & Briefings", icon: "file-text" },
  { key: "operational_email", label: "Operational Email", icon: "mail" },
  { key: "keyword_analysis", label: "Keyword Analysis", icon: "chart-line" },
  { key: "administration", label: "Administration", icon: "settings" },
] as const;

export type BrandingDepartmentKey = typeof BRANDING_DEPARTMENTS[number]["key"];
export type BrandingModuleKey = typeof BRANDING_MODULES[number]["key"];
export type BrandIconKey = typeof BRANDING_ICON_OPTIONS[number]["key"];

export const BRANDING_ICON_OPTIONS = [
  { key: "book-open", label: "Open book" },
  { key: "boxes", label: "Boxes" },
  { key: "cable", label: "Cable" },
  { key: "chart-line", label: "Chart" },
  { key: "file-text", label: "Document" },
  { key: "globe", label: "Globe" },
  { key: "layout-dashboard", label: "Dashboard" },
  { key: "mail", label: "Mail" },
  { key: "map", label: "Map" },
  { key: "network", label: "Network" },
  { key: "radio", label: "Radio" },
  { key: "server", label: "Server" },
  { key: "settings", label: "Settings" },
  { key: "shield-check", label: "Shield" },
] as const;

const ICONS: Record<BrandIconKey, LucideIcon> = {
  "book-open": BookOpen,
  boxes: Boxes,
  cable: Cable,
  "chart-line": ChartLine,
  "file-text": FileText,
  globe: Globe,
  "layout-dashboard": LayoutDashboard,
  mail: Mail,
  map: Map,
  network: Network,
  radio: Radio,
  server: Server,
  settings: Settings,
  "shield-check": ShieldCheck,
};

export type BrandingSettings = {
  organization_name: string;
  application_name: string;
  /** Legacy single-logo alias; the API keeps this mapped to the light-background logo. */
  logo_data_url: string;
  logo_dark_background_data_url: string;
  logo_light_background_data_url: string;
  favicon_data_url: string;
  app_icon: BrandIconKey;
  primary_color: string;
  accent_color: string;
  department_names: Record<BrandingDepartmentKey, string>;
  module_labels: Record<BrandingModuleKey, string>;
  module_icons: Record<BrandingModuleKey, BrandIconKey>;
  pdf_classification_label: string;
  pdf_footer: string;
};

export const DEFAULT_BRANDING: BrandingSettings = {
  organization_name: "NOC Intelligence Fusion Center",
  application_name: "NOC IFC",
  logo_data_url: "",
  logo_dark_background_data_url: "",
  logo_light_background_data_url: "",
  favicon_data_url: "",
  app_icon: "map",
  primary_color: "#102A43",
  accent_color: "#087F8C",
  department_names: {
    situational_awareness: "Situational awareness",
    operations: "Operations",
    analysis_administration: "Analysis & administration",
  },
  module_labels: Object.fromEntries(BRANDING_MODULES.map(module => [module.key, module.label])) as BrandingSettings["module_labels"],
  module_icons: Object.fromEntries(BRANDING_MODULES.map(module => [module.key, module.icon])) as BrandingSettings["module_icons"],
  pdf_classification_label: "EXECUTIVE REPORT",
  pdf_footer: "Prepared by NOC Intelligence Fusion Center.",
};

export function getBrandIcon(key?: string | null): LucideIcon {
  return key && key in ICONS ? ICONS[key as BrandIconKey] : Map;
}

export function getBrandedModuleLabel(title: string, branding: BrandingSettings): string {
  const module = BRANDING_MODULES.find(item => item.label === title
    || item.key === "administration" && title === "Settings & Admin");
  return module ? branding.module_labels[module.key] || title : title;
}

export function useBranding() {
  return useQuery({
    queryKey: BRANDING_QUERY_KEY,
    queryFn: () => api.get<BrandingSettings>("/system/branding").then(response => response.data),
    staleTime: 5 * 60 * 1000,
    retry: 1,
  });
}
