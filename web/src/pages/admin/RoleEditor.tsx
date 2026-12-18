import { useEffect, useState } from "react";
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
import { abilityLabel, GrantGrid, GrantGroup, GrantOption, TAB_GROUP_LABELS, type Catalog, type RoleRecord } from "./RoleGrants";
import { RoleWizard } from "./RoleWizard";

export type { RoleRecord } from "./RoleGrants";

type Category = "pages" | "tabs" | "actions" | "siteTypes";
type GrantField = "permissions" | "site_types";

const CATEGORY_LABELS: Record<Category, string> = { pages: "Pages", tabs: "Tabs", actions: "Actions", siteTypes: "Site types" };
const EMPTY_ROLE: RoleRecord = { name: "", permissions: [], site_types: [] };
/** The server recreates these at startup and refuses to delete them. */
const BUILT_IN_ROLES = ["admin", "analyst", "viewer", "user-admin"];

/**
 * Edit and (with `identity.roles.delete`) delete roles; **New role** opens the step-by-step `RoleWizard`.
 * `grantable`/`grantableSites` are the editor's own permissions (null = all) for disabling what they cannot delegate.
 */
export function RoleEditor({ roles, canDelete = false, grantable = null, grantableSites = null }: {
  roles: RoleRecord[];
  canDelete?: boolean;
  grantable?: ReadonlySet<string> | null;
  grantableSites?: ReadonlySet<string> | null;
}) {
  const queryClient = useQueryClient();
  const catalogQuery = useQuery({ queryKey: ["permission-catalog"], queryFn: () => api.get<Catalog>("/permissions/catalog").then(r => r.data), staleTime: 300000 });
  const siteTypesQuery = useQuery({ queryKey: ["role-site-types"], queryFn: () => api.get<string[]>("/user-admin/site-types").then(r => r.data), staleTime: 300000 });

  // `editing` is the existing role's name, or "" while creating a new role.
  const [editing, setEditing] = useState("");
  const [draft, setDraft] = useState<RoleRecord>(EMPTY_ROLE);
  const [category, setCategory] = useState<Category>("pages");
  const [filter, setFilter] = useState("");
  const [wizardOpen, setWizardOpen] = useState(false);
  // A role created in the wizard is selected for editing once the refreshed role list includes it.
  const [created, setCreated] = useState("");

  const refresh = () => ["admin-roles", "admin-role-definitions"].forEach(key => queryClient.invalidateQueries({ queryKey: [key] }));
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

  useEffect(() => {
    if (created && roles.some(role => role.name === created)) {
      selectRole(created);
      setCreated("");
    }
    // selectRole only reads `roles`, which is already a dependency.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [created, roles]);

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

  const grant = (field: GrantField, key: string, label: string, description = "") => {
    const checked = draft[field].includes(key);
    const allowed = field === "permissions" ? !grantable || grantable.has(key) : !grantableSites || grantableSites.has(key);
    return <GrantOption key={key} checked={checked} label={label} permissionKey={key} description={description} disabled={!allowed && !checked} onToggle={() => toggle(field, key)} />;
  };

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
                  <option value="">Select a role</option>
                  {roles.map(role => <option key={role.name} value={role.name}>{role.name}</option>)}
                </Select>
              </Field>
              <Field label="Role name">
                <Input disabled value={draft.name} placeholder="Select a role to edit" />
              </Field>
              <Button icon={Plus} onClick={() => setWizardOpen(true)}>New role</Button>
            </div>

            {!editing ? (
              <p className="px-5 py-8 text-center text-xs text-fg-muted">Select a role to edit its permissions, or choose <strong className="text-fg">New role</strong> to create one step by step.</p>
            ) : <>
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
                <GrantGroup key={group} label={group}>{items.map(item => grant("permissions", item.id, abilityLabel(item.key), item.description))}</GrantGroup>
              ))}
              {category === "siteTypes" && (
                <>
                  <p className="text-[11px] text-fg-muted">Site types scope the facility data available to this role.</p>
                  <GrantGrid>{siteOptions.map(({ site, description }) => grant("site_types", site, site, description))}</GrantGrid>
                </>
              )}
              {visibleCount === 0 && <p className="rounded-sm border border-dashed border-line p-4 text-center text-xs text-fg-muted">No permissions match this filter.</p>}
            </div>

            <div className="flex flex-wrap items-center gap-3 border-t border-line px-5 py-3">
              <span className="mr-auto text-[11px] text-fg-muted">Changes apply to every account assigned this role.</span>
              {canDelete && !BUILT_IN_ROLES.includes(editing) && (
                <ConfirmButton icon={Trash2} loading={remove.isPending} confirmTitle={`Delete role ${editing}?`} confirmLabel="Delete role"
                  confirmDescription="Roles still assigned to users or named by pending invitations cannot be deleted; reassign or revoke them first."
                  onConfirm={() => remove.mutate(editing)}>
                  Delete role
                </ConfirmButton>
              )}
              <Button variant="primary" icon={Save} loading={update.isPending} onClick={() => update.mutate(draft)}>
                Save permission changes
              </Button>
            </div>
            </>}
            <RoleWizard open={wizardOpen} onClose={() => setWizardOpen(false)} onCreated={name => { setCreated(name); refresh(); }}
              catalog={catalog!} siteTypes={siteTypes} existingNames={roles.map(role => role.name)}
              grantable={grantable} grantableSites={grantableSites} />
          </>
        )}
    </Panel>
  );
}
