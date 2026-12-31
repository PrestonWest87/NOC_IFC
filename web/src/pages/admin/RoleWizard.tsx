import { useMemo, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { ArrowLeft, ArrowRight, Check } from "lucide-react";
import { Dialog } from "../../components/ui/Dialog";
import { Button } from "../../components/ui/Button";
import { Field, Input } from "../../components/ui/Form";
import { Notice } from "../../components/ui/Badge";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";
import { abilityLabel, GrantGrid, GrantGroup, GrantOption, TAB_GROUP_PAGES, type Catalog, type RoleRecord } from "./RoleGrants";

/** Ability groups whose permissions act on one page; they are offered on that page's step. */
const GROUP_PAGES: Record<string, string> = {
  "Threat Telemetry": "page.threat-telemetry",
  "AIOps RCA": "page.aiops-rca",
  "Shift Logbook": "page.shift-logbook",
  "Resource Allocation": "page.resources",
  "Operational Email": "page.operational-email",
  "Fiber Incident Console": "page.fiber-incidents",
  "Reports and Email": "page.reporting",
  "Risk Operations": "page.dashboards",
  "Application Settings": "page.admin",
  "Users and Recovery": "page.admin",
  Administration: "page.admin",
};
/** Abilities that live on a different page than their group suggests. */
const ABILITY_PAGES: Record<string, string> = {
  "email.templates.manage": "page.operational-email",
  "resources.settings.manage": "page.resources",
};

type Step = { kind: "name" } | { kind: "pages" } | { kind: "page"; pageId: string } | { kind: "other" } | { kind: "sites" } | { kind: "summary" };
type Action = Catalog["actions"][number];

/**
 * Step-by-step role creation: name, pages, one step per selected page (its tabs and the abilities that act on it),
 * remaining abilities, site types, then a summary. Cancel discards the draft. `grantable`/`grantableSites` are the
 * creator's own permissions (null means everything); anything else is shown disabled because the server would refuse it.
 */
export function RoleWizard({ open, onClose, onCreated, catalog, siteTypes, existingNames, grantable, grantableSites }: {
  open: boolean;
  onClose: () => void;
  onCreated: (name: string) => void;
  catalog: Catalog;
  siteTypes: string[];
  existingNames: string[];
  grantable: ReadonlySet<string> | null;
  grantableSites: ReadonlySet<string> | null;
}) {
  const [draft, setDraft] = useState<RoleRecord>({ name: "", permissions: [], site_types: [] });
  const [index, setIndex] = useState(0);

  const actions = useMemo(() => catalog.actions.filter(action => !action.legacy), [catalog]);
  const pageOf = (action: Action) => ABILITY_PAGES[action.id] ?? GROUP_PAGES[action.group];
  const tabsOf = (pageId: string) => Object.entries(catalog.tabs).filter(([group]) => TAB_GROUP_PAGES[group] === pageId).flatMap(([, tabs]) => tabs);
  const abilitiesOf = (pageId: string) => actions.filter(action => pageOf(action) === pageId);
  const pages = catalog.pages;
  const selectedPages = pages.filter(page => draft.permissions.includes(page.id));
  // Abilities not offered on a selected page's step.
  const otherAbilities = actions.filter(action => !selectedPages.some(page => page.id === pageOf(action)));

  const steps: Step[] = [
    { kind: "name" }, { kind: "pages" },
    ...selectedPages.map(page => ({ kind: "page" as const, pageId: page.id })),
    { kind: "other" }, { kind: "sites" }, { kind: "summary" },
  ];
  const step = steps[Math.min(index, steps.length - 1)];
  const label = (id: string) => pages.find(page => page.id === id)?.key ?? id;

  const name = draft.name.trim();
  const nameError = !name ? "Enter a role name." : name.length > 64 ? "Use at most 64 characters."
    : existingNames.some(existing => existing.toLocaleLowerCase() === name.toLocaleLowerCase()) ? "A role with this name already exists." : "";

  const can = (id: string) => !grantable || grantable.has(id);
  const has = (id: string) => draft.permissions.includes(id);
  const toggle = (id: string) => setDraft(current => ({
    ...current,
    permissions: current.permissions.includes(id) ? current.permissions.filter(item => item !== id) : [...current.permissions, id],
  }));
  // Removing a page also removes its tabs and page abilities so the summary never lists orphans.
  const togglePage = (pageId: string) => setDraft(current => {
    if (!current.permissions.includes(pageId)) return { ...current, permissions: [...current.permissions, pageId] };
    const owned = new Set([pageId, ...tabsOf(pageId).map(tab => tab.id), ...abilitiesOf(pageId).map(action => action.id)]);
    return { ...current, permissions: current.permissions.filter(item => !owned.has(item)) };
  });
  const toggleSite = (site: string) => setDraft(current => ({
    ...current,
    site_types: current.site_types.includes(site) ? current.site_types.filter(item => item !== site) : [...current.site_types, site],
  }));

  const reset = () => { setDraft({ name: "", permissions: [], site_types: [] }); setIndex(0); };
  const cancel = () => { reset(); onClose(); };
  const create = useMutation({
    mutationFn: () => api.post("/user-admin/roles", { ...draft, name }),
    onSuccess: () => { toast({ tone: "success", title: `Role ${name} created` }); onCreated(name); reset(); onClose(); },
    onError: error => toast({ tone: "danger", title: "Role not created", message: getApiErrorMessage(error) }),
  });

  const ability = (action: Action) => (
    <GrantOption key={action.id} checked={has(action.id)} label={abilityLabel(action.key)} permissionKey={action.id}
      description={action.description} disabled={!can(action.id) && !has(action.id)} onToggle={() => toggle(action.id)} />
  );
  const titles: Record<Step["kind"], string> = {
    name: "Name the role", pages: "Choose pages", page: step.kind === "page" ? label(step.pageId) : "",
    other: "Other permissions", sites: "Site types", summary: "Review and create",
  };
  const blocked = step.kind === "name" && Boolean(nameError);

  return (
    <Dialog open={open} onClose={cancel} size="lg" title={`New role · ${titles[step.kind]}`}
      description={`Step ${index + 1} of ${steps.length}. Nothing is saved until you create the role on the last step.`}
      footer={(
        <>
          <Button variant="ghost" onClick={cancel} className="mr-auto">Cancel</Button>
          {index > 0 && <Button icon={ArrowLeft} onClick={() => setIndex(index - 1)}>Back</Button>}
          {step.kind === "summary"
            ? <Button variant="primary" icon={Check} loading={create.isPending} onClick={() => create.mutate()}>Create role</Button>
            : <Button variant="primary" icon={ArrowRight} disabled={blocked} onClick={() => setIndex(index + 1)}>Next</Button>}
        </>
      )}>
      <ol aria-label="Steps" className="mb-4 flex flex-wrap gap-1.5">
        {steps.map((item, position) => (
          <li key={`${item.kind}-${position}`} aria-current={position === index ? "step" : undefined}
            className={position === index ? "rounded-sm bg-accent-cyan/15 px-2 py-0.5 text-[11px] font-semibold text-fg" : "rounded-sm px-2 py-0.5 text-[11px] text-fg-muted"}>
            {item.kind === "page" ? label(item.pageId) : titles[item.kind]}
          </li>
        ))}
      </ol>

      {step.kind === "name" && (
        <Field label="Role name" hint="Describe who holds it, for example regional-operator." error={draft.name ? nameError || undefined : undefined}>
          <Input autoFocus maxLength={64} value={draft.name} onChange={e => setDraft({ ...draft, name: e.target.value })}
            onKeyDown={e => { if (e.key === "Enter" && !nameError) setIndex(1); }} />
        </Field>
      )}

      {step.kind === "pages" && (
        <div className="grid gap-3">
          <p className="text-xs text-fg-muted">A page lets its holders open it and read its content. The next steps show each page's tabs and actions.</p>
          <GrantGrid>
            {pages.map(page => (
              <GrantOption key={page.id} checked={has(page.id)} label={page.key} permissionKey={page.id} description={page.description}
                disabled={!can(page.id) && !has(page.id)} onToggle={() => togglePage(page.id)} />
            ))}
          </GrantGrid>
        </div>
      )}

      {step.kind === "page" && (
        <div className="grid gap-4">
          {tabsOf(step.pageId).length > 0 ? (
            <GrantGroup label="Tabs on this page">
              {tabsOf(step.pageId).map(tab => (
                <GrantOption key={tab.id} checked={has(tab.id)} label={tab.label} permissionKey={tab.id} description=""
                  disabled={!can(tab.id) && !has(tab.id)} onToggle={() => toggle(tab.id)} />
              ))}
            </GrantGroup>
          ) : <p className="text-xs text-fg-muted">This page has no separately granted tabs; the page permission opens all of it.</p>}
          {abilitiesOf(step.pageId).length > 0 && (
            <GrantGroup label="Actions on this page">{abilitiesOf(step.pageId).map(ability)}</GrantGroup>
          )}
        </div>
      )}

      {step.kind === "other" && (
        <div className="grid gap-4">
          <p className="text-xs text-fg-muted">Permissions that are not tied to a page you selected. Most roles need none of these.</p>
          {Array.from(new Set(otherAbilities.map(action => action.group))).map(group => (
            <GrantGroup key={group} label={group}>{otherAbilities.filter(action => action.group === group).map(ability)}</GrantGroup>
          ))}
        </div>
      )}

      {step.kind === "sites" && (
        <div className="grid gap-3">
          <p className="text-xs text-fg-muted">Site types limit which facilities and site actions this role grants. A user with several roles gets the site types granted by all of them.</p>
          <GrantGrid>
            {siteTypes.map(site => (
              <GrantOption key={site} checked={draft.site_types.includes(site)} label={site} permissionKey={site} description=""
                disabled={Boolean(grantableSites) && !grantableSites!.has(site) && !draft.site_types.includes(site)} onToggle={() => toggleSite(site)} />
            ))}
          </GrantGrid>
        </div>
      )}

      {step.kind === "summary" && (
        <RoleSummary name={name} pages={selectedPages} tabsOf={tabsOf} abilitiesOf={abilitiesOf} otherAbilities={otherAbilities}
          permissions={draft.permissions} siteTypes={draft.site_types} />
      )}
    </Dialog>
  );
}

function RoleSummary({ name, pages, tabsOf, abilitiesOf, otherAbilities, permissions, siteTypes }: {
  name: string;
  pages: Catalog["pages"];
  tabsOf: (pageId: string) => Catalog["tabs"][string];
  abilitiesOf: (pageId: string) => Action[];
  otherAbilities: Action[];
  permissions: string[];
  siteTypes: string[];
}) {
  const held = <T extends { id: string }>(items: T[]) => items.filter(item => permissions.includes(item.id));
  const others = held(otherAbilities);
  const pagesWithoutTabs = pages.filter(page => tabsOf(page.id).length > 0 && held(tabsOf(page.id)).length === 0);
  const list = (values: string[]) => values.length ? values.join(", ") : "None";

  return (
    <div className="grid gap-3 text-xs">
      <p><span className="text-fg-muted">Role</span> <strong className="text-fg">{name}</strong></p>
      {pagesWithoutTabs.length > 0 && (
        <Notice tone="warning">No tabs selected for {pagesWithoutTabs.map(page => page.key).join(", ")}; holders will open the page but see no tabs.</Notice>
      )}
      {pages.length === 0 && <Notice tone="warning">No pages selected. Holders will only reach Account settings unless another role grants pages.</Notice>}
      <dl className="grid gap-2">
        {pages.map(page => (
          <div key={page.id} className="rounded-sm border border-line p-3">
            <dt className="font-semibold text-fg">{page.key}</dt>
            <dd className="mt-1 text-fg-secondary"><span className="text-fg-muted">Tabs:</span> {list(held(tabsOf(page.id)).map(tab => tab.label))}</dd>
            <dd className="text-fg-secondary"><span className="text-fg-muted">Actions:</span> {list(held(abilitiesOf(page.id)).map(action => abilityLabel(action.key)))}</dd>
          </div>
        ))}
        <div className="rounded-sm border border-line p-3">
          <dt className="font-semibold text-fg">Other permissions</dt>
          <dd className="mt-1 text-fg-secondary">{list(others.map(action => abilityLabel(action.key)))}</dd>
        </div>
        <div className="rounded-sm border border-line p-3">
          <dt className="font-semibold text-fg">Site types</dt>
          <dd className="mt-1 text-fg-secondary">{list(siteTypes)}</dd>
        </div>
      </dl>
      {permissions.includes("system.admin") && <Notice tone="danger">This role grants full administrative access.</Notice>}
    </div>
  );
}
