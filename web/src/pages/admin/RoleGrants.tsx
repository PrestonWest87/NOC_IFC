import type { ReactNode } from "react";
import { cx } from "../../utils/cx";

/** Persisted role grants: permission IDs and site types. `unknown_permissions` are stored IDs the catalog no longer has. */
export type RoleRecord = { name: string; permissions: string[]; site_types: string[]; unknown_permissions?: string[] };

/** Canonical page/action/tab schema from the permission-catalog endpoint; `id` is what roles store, `key` is the label. */
/** `area` names the feature area whose moderator (`areas[].admin_permission`) may hand it out; `elevated` grants only a full administrator may confer. */
type Tagged = { area?: string; shared?: boolean; elevated?: boolean };
export type Catalog = {
  areas: { id: string; label: string; admin_permission: string }[];
  pages: ({ id: string; key: string; description: string } & Tagged)[];
  actions: ({ id: string; key: string; group: string; description: string; legacy?: boolean } & Tagged)[];
  tabs: Record<string, ({ id: string; key: string; label: string; tab: string } & Tagged)[]>;
};

export const TAB_GROUP_LABELS: Record<string, string> = {
  dashboard: "Dashboards", threatTelemetry: "Threat Telemetry", regionalGrid: "Regional Grid", threatHunting: "Threat Hunting",
  aiopsRca: "AIOps RCA", shiftLogbook: "Shift Log", reporting: "Reporting", resources: "Resource Allocation", settings: "Administration",
};

/** Catalog tab groups belong to these pages (mirrors the backend PermissionCatalog). */
export const TAB_GROUP_PAGES: Record<string, string> = {
  dashboard: "page.dashboards", threatTelemetry: "page.threat-telemetry", regionalGrid: "page.regional-grid",
  threatHunting: "page.threat-hunting", aiopsRca: "page.aiops-rca", shiftLogbook: "page.shift-logbook",
  reporting: "page.reporting", resources: "page.resources", settings: "page.admin",
};

/** Strip the label prefix shown elsewhere ("Action: ", "Admin: ", "System: "). */
export const abilityLabel = (key: string) => key.replace(/^(Action|Admin|System): /, "");

export function GrantGrid({ children }: { children: ReactNode }) {
  return <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3 3xl:grid-cols-4">{children}</div>;
}

export function GrantGroup({ label, children }: { label: string; children: ReactNode }) {
  return (
    <fieldset className="min-w-0 rounded-sm border border-line p-3">
      <legend className="px-1.5 text-[11px] font-semibold text-fg-secondary">{label}</legend>
      <GrantGrid>{children}</GrantGrid>
    </fieldset>
  );
}

/** One grant checkbox. `disabled` marks a permission the current user cannot delegate (the server refuses it too). */
export function GrantOption({ checked, label, permissionKey, description, onToggle, disabled = false }: {
  checked: boolean; label: string; permissionKey: string; description: string; onToggle: () => void; disabled?: boolean;
}) {
  return (
    <label className={cx("flex min-w-0 items-start gap-2.5 rounded-sm border p-3 transition-colors",
      disabled ? "cursor-not-allowed border-line bg-card opacity-60" : "cursor-pointer",
      !disabled && (checked ? "border-accent-cyan/60 bg-accent-cyan/5" : "border-line bg-card hover:border-fg-muted"))}>
      <input type="checkbox" aria-label={`Grant ${label}`} checked={checked} disabled={disabled} onChange={onToggle} className="mt-0.5 size-4 shrink-0 accent-accent-cyan" />
      <span className="grid min-w-0 gap-0.5">
        <strong className="text-xs font-semibold text-fg">{label}</strong>
        {description && <span className="text-[11px] leading-4 text-fg-muted">{description}</span>}
        {disabled && <span className="text-[11px] leading-4 text-fg-muted">Not in your own roles, so you cannot grant it.</span>}
        {permissionKey !== label && <code className="font-mono text-[10px] [overflow-wrap:anywhere] text-fg-muted">{permissionKey}</code>}
      </span>
    </label>
  );
}
