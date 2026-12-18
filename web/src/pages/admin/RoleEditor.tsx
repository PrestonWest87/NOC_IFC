import { useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Save, Search, Shield, Trash2 } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { ConfirmButton } from "../../components/ui/ConfirmButton";
import { Field, Input, Select } from "../../components/ui/Form";
import { Notice } from "../../components/ui/Badge";
import { Skeleton, Stat } from "../../components/ui/Data";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";
import { cx } from "../../utils/cx";

/** Persisted role grants: permission IDs and site types. `unknown_permissions` are stored IDs the catalog no longer has. */
export type RoleRecord = { name: string; permissions: string[]; site_types: string[]; unknown_permissions?: string[] };
type Category = "pages" | "tabs" | "actions" | "siteTypes";
type GrantField = "permissions" | "site_types";
/** Canonical page/action/tab schema from the permission-catalog endpoint; `id` is what roles store, `key` is the label. */
type Catalog = {
  pages: { id: string; key: string; description: string }[];
  actions: { id: string; key: string; group: string; description: string; legacy?: boolean }[];
  tabs: Record<string, { id: string; key: string; label: string; tab: string }[]>;
};

const TAB_GROUP_LABELS: Record<string, string> = {
  dashboard: "Dashboards", threatTelemetry: "Threat Telemetry", regionalGrid: "Regional Grid", threatHunting: "Threat Hunting",
  aiopsRca: "AIOps RCA", shiftLogbook: "Shift Log", reporting: "Reporting", settings: "Administration",
};
const CATEGORY_LABELS: Record<Category, string> = { pages: "Pages", tabs: "Tabs", actions: "Actions", siteTypes: "Site types" };
const EMPTY_ROLE: RoleRecord = { name: "", permissions: [], site_types: [] };
/** The server recreates these at startup and refuses to delete them. */
const BUILT_IN_ROLES = ["admin", "analyst", "viewer", "user-admin"];

/** Create, edit, and (with `identity.roles.delete`) delete roles. Grants are default-deny. */
export function RoleEditor({ roles, canDelete = false }: { roles: RoleRecord[]; canDelete?: boolean }) {
  const queryClient = useQueryClient();
  const catalogQuery = useQuery({ queryKey: ["permission-catalog"], queryFn: () => api.get<Catalog>("/permissions/catalog").then(r => r.data), staleTime: 300000 });
  const siteTypesQuery = useQuery({ queryKey: ["role-site-types"], queryFn: () => api.get<string[]>("/user-admin/site-types").then(r => r.data), staleTime: 300000 });

  // `editing` is the existing role's name, or "" while creating a new role.
  const [editing, setEditing] = useState("");
  const [draft, setDraft] = useState<RoleRecord>(EMPTY_ROLE);
  const [category, setCategory] = useState<Category>("pages");
  const [filter, setFilter] = useState("");

  const refresh = () => ["admin-roles", "admin-role-definitions"].forEach(key => queryClient.invalidateQueries({ queryKey: [key] }));
  const create = useMutation({
    mutationFn: (role: RoleRecord) => api.post("/user-admin/roles", role),
    onSuccess: () => { toast({ tone: "success", title: "Role created" }); refresh(); startNew(); },
    onError: error => toast({ tone: "danger", title: "Role not created", message: getApiErrorMessage(error) }),
  });
  const update = useMutation({
    mutationFn: (role: RoleRecord) => api.put(`/user-admin/roles/${encodeURIComponent(role.name)}`, role),
    onSuccess: (_response, role) => { toast({ tone: "success", title: `Permissions saved for ${role.name}` }); refresh(); },
    onError: error => toast({ tone: "danger", title: "Permissions not saved", message: getApiErrorMessage(error) }),
  });

  const remove = useMutation({
    mutationFn: (name: string) => api.delete(`/user-admin/roles/${encodeURIComponent(name)}`),
    onSuccess: (_response, name) => { toast({ tone: "success", title: `Role ${name} deleted` }); refresh(); startNew(); },
    onError: error => toast({ tone: "danger", title: "Role not deleted", message: getApiErrorMessage(error) }),
  });

  const startNew = () => { setEditing(""); setDraft(EMPTY_ROLE); setCategory("pages"); setFilter(""); };
  const selectRole = (name: string) => {
    const role = roles.find(item => item.name === name);
    if (!role) return startNew();
    setEditing(name);
    setDraft({ ...role, permissions: [...(role.permissions || [])], site_types: [...(role.site_types || [])] });
    setCategory("pages");
    setFilter("");
  };
  const toggle = (field: GrantField, key: string) => setDraft(current => ({
    ...current,
    [field]: current[field].includes(key) ? current[field].filter(item => item !== key) : [...current[field], key],
  }));

  const catalog = catalogQuery.data;
  const siteTypes = siteTypesQuery.data || [];
  const tabGroups = catalog ? Object.entries(catalog.tabs).map(([group, items]) => ({ group, label: TAB_GROUP_LABELS[group] || group, items })) : [];
  const currentActions = catalog?.actions.filter(action => !action.legacy) || [];
  const actionGroups = Array.from(currentActions.reduce((groups, action) => groups.set(action.group, [...(groups.get(action.group) || []), action]), new Map<string, Catalog["actions"]>()));
  const pageIds = new Set((catalog?.pages || []).map(page => page.id));
  const tabIds = new Set(tabGroups.flatMap(group => group.items.map(item => item.id)));
  const actionIds = new Set(currentActions.map(action => action.id));
  const counts: Record<Category, number> = {
    pages: draft.permissions.filter(id => pageIds.has(id)).length,
    tabs: draft.permissions.filter(id => tabIds.has(id)).length,
    actions: draft.permissions.filter(id => actionIds.has(id)).length,
    siteTypes: draft.site_types.length,
  };

  const query = filter.trim().toLocaleLowerCase();
  const matches = (...text: string[]) => !query || text.join(" ").toLocaleLowerCase().includes(query);
  const pages = (catalog?.pages || []).filter(page => matches(page.key, page.id, page.description));
  const tabs = tabGroups.map(group => ({ ...group, items: group.items.filter(item => matches(item.key, item.id, item.label)) })).filter(group => group.items.length);
  const actions = actionGroups.map(([group, items]) => [group, items.filter(item => matches(item.key, item.id, item.description))] as const).filter(([, items]) => items.length);
  // Grants for site types no longer in the catalog stay listed so they can be removed.
  const siteOptions = Array.from(new Set([...siteTypes, ...draft.site_types])).map(site => ({
    site, description: siteTypes.includes(site) ? "" : "Legacy site type no longer in the catalog. Uncheck it to remove this grant.",
  })).filter(option => matches(option.site, option.description));
  const visibleCount = { pages: pages.length, tabs: tabs.reduce((sum, group) => sum + group.items.length, 0), actions: actions.reduce((sum, [, items]) => sum + items.length, 0), siteTypes: siteOptions.length }[category];

  const grant = (field: GrantField, key: string, label: string, description = "") => (
    <GrantOption key={key} checked={draft[field].includes(key)} label={label} permissionKey={key} description={description} onToggle={() => toggle(field, key)} />
  );
  const saving = create.isPending || update.isPending;

  return (
    <Panel flush title={<span className="inline-flex items-center gap-2"><Shield className="size-4 text-fg-muted" aria-hidden />Role & permission editor</span>}
      description="Assign page access, tab visibility, actions, and site scope separately. Grants are default-deny and apply to every account with this role.">
      {catalogQuery.isLoading || siteTypesQuery.isLoading ? <div className="p-5"><Skeleton className="h-64" /></div>
        : catalogQuery.isError || siteTypesQuery.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(catalogQuery.error || siteTypesQuery.error)}</Notice></div>
        : (
          <>
            <div className="grid items-end gap-3 border-b border-line px-5 py-4 md:grid-cols-[1fr_1fr_auto]">
              <Field label="Role to edit">
                <Select value={editing} onChange={e => selectRole(e.target.value)}>
                  <option value="">Create a new role</option>
                  {roles.map(role => <option key={role.name} value={role.name}>{role.name}</option>)}
                </Select>
              </Field>
              <Field label="Role name">
                <Input disabled={Boolean(editing)} maxLength={64} placeholder="e.g. regional-operator" value={draft.name} onChange={e => setDraft({ ...draft, name: e.target.value })} />
              </Field>
              <Button icon={Plus} onClick={startNew}>New role</Button>
            </div>

            <div className="grid grid-cols-2 gap-px border-b border-line bg-line md:grid-cols-4">
              {(Object.keys(CATEGORY_LABELS) as Category[]).map(id => (
                <button key={id} type="button" aria-pressed={category === id} onClick={() => { setCategory(id); setFilter(""); }}
                  className={cx("bg-card px-5 py-3 text-left transition-colors hover:bg-card-hover", category === id && "bg-surface-raised shadow-[inset_0_-2px_0_var(--accent-cyan)]")}>
                  <Stat label={`${CATEGORY_LABELS[id]} granted`} value={counts[id]} />
                </button>
              ))}
            </div>

            <div className="grid gap-4 px-5 py-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <p className="text-xs text-fg-muted">Select only the {CATEGORY_LABELS[category].toLowerCase()} this role needs.</p>
                <div className="relative w-full sm:w-80">
                  <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-muted" aria-hidden />
                  <Input aria-label={`Filter ${CATEGORY_LABELS[category]}`} placeholder="Filter this category" value={filter} onChange={e => setFilter(e.target.value)} className="pl-9" />
                </div>
              </div>

              {Boolean(draft.unknown_permissions?.length) && (
                <Notice tone="warning">This role also holds permissions this version does not recognize; they are kept unchanged: {draft.unknown_permissions!.join(", ")}</Notice>
              )}
              {category === "pages" && <GrantGrid>{pages.map(page => grant("permissions", page.id, page.key, page.description))}</GrantGrid>}
              {category === "tabs" && tabs.map(group => (
                <GrantGroup key={group.group} label={group.label}>{group.items.map(item => grant("permissions", item.id, item.label))}</GrantGroup>
              ))}
              {category === "actions" && actions.map(([group, items]) => (
                <GrantGroup key={group} label={group}>{items.map(item => grant("permissions", item.id, item.key.replace(/^(Action|Admin|System): /, ""), item.description))}</GrantGroup>
              ))}
              {category === "siteTypes" && (
                <>
                  <p className="text-[11px] text-fg-muted">Site types scope the facility data available to this role.</p>
                  <GrantGrid>{siteOptions.map(({ site, description }) => grant("site_types", site, site, description))}</GrantGrid>
                </>
              )}
              {visibleCount === 0 && <p className="rounded-sm border border-dashed border-line p-4 text-center text-xs text-fg-muted">No permissions match this filter.</p>}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-5 py-3">
              <span className="text-[11px] text-fg-muted">Changes apply to every account assigned this role.</span>
              {canDelete && editing && !BUILT_IN_ROLES.includes(editing) && (
                <ConfirmButton icon={Trash2} loading={remove.isPending} confirmTitle={`Delete role ${editing}?`} confirmLabel="Delete role"
                  confirmDescription="Roles still assigned to users or named by pending invitations cannot be deleted; reassign or revoke them first."
                  onConfirm={() => remove.mutate(editing)}>
                  Delete role
                </ConfirmButton>
              )}
              <Button variant="primary" icon={Save} loading={saving} disabled={!draft.name.trim()} onClick={() => editing ? update.mutate(draft) : create.mutate(draft)}>
                {editing ? "Save permission changes" : "Create role"}
              </Button>
            </div>
          </>
        )}
    </Panel>
  );
}

function GrantGrid({ children }: { children: ReactNode }) {
  return <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3 3xl:grid-cols-4">{children}</div>;
}

function GrantGroup({ label, children }: { label: string; children: ReactNode }) {
  return (
    <fieldset className="min-w-0 rounded-sm border border-line p-3">
      <legend className="px-1.5 text-[11px] font-semibold text-fg-secondary">{label}</legend>
      <GrantGrid>{children}</GrantGrid>
    </fieldset>
  );
}

function GrantOption({ checked, label, permissionKey, description, onToggle }: { checked: boolean; label: string; permissionKey: string; description: string; onToggle: () => void }) {
  return (
    <label className={cx("flex min-w-0 cursor-pointer items-start gap-2.5 rounded-sm border p-3 transition-colors", checked ? "border-accent-cyan/60 bg-accent-cyan/5" : "border-line bg-card hover:border-fg-muted")}>
      <input type="checkbox" aria-label={`Grant ${label}`} checked={checked} onChange={onToggle} className="mt-0.5 size-4 shrink-0 accent-accent-cyan" />
      <span className="grid min-w-0 gap-0.5">
        <strong className="text-xs font-semibold text-fg">{label}</strong>
        {description && <span className="text-[11px] leading-4 text-fg-muted">{description}</span>}
        {permissionKey !== label && <code className="font-mono text-[10px] [overflow-wrap:anywhere] text-fg-muted">{permissionKey}</code>}
      </span>
    </label>
  );
}
