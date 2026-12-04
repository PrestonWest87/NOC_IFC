import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Boxes, HardHat, Home, Loader2, Pencil, Plus, RefreshCw, Save, Trash2, Truck, X } from "lucide-react";
import api, { getApiErrorMessage } from "../utils/api";
import { useAuth } from "../utils/AuthContext";
import { isAdministrator } from "../utils/permissions";
import { formatInChicago } from "../utils/timezone";

type Location = {
  kind: string; label: string; site_kind: string | null; site_id: number | null; site_name: string | null;
  tech_id: number | null; tech_name: string | null; offsite_custodian: string | null;
};
type Equipment = {
  id: number; name: string; category: string; status: string; status_description: string; is_permanent: boolean;
  location: Location; updated_at: string; updated_by: string | null;
};
type Personnel = {
  id: number; name: string; contact: string; status: string; site_kind: string;
  site_id: number | null; site_name: string; updated_at: string; updated_by: string | null;
};
type Site = { id: number; name: string | null };
type HomeBase = { site_id: number | null; name: string };

const CATEGORIES: Record<string, string> = {
  MOBILE_GENERATOR: "Mobile generator", STATIC_GENERATOR: "Static generator", REPLACEMENT_EQUIPMENT: "Replacement equipment",
};
const EQUIPMENT_STATUSES: Record<string, { label: string; color: string }> = {
  READY: { label: "Ready", color: "var(--accent-green)" },
  NOT_READY: { label: "Not ready", color: "var(--accent-red)" },
  DEPLOYED: { label: "Deployed", color: "var(--accent-blue)" },
  MAINTENANCE: { label: "Maintenance", color: "var(--accent-orange)" },
};
const PERSONNEL_STATUSES: Record<string, { label: string; color: string }> = {
  AVAILABLE: { label: "Available", color: "var(--accent-green)" },
  ON_SITE: { label: "On site", color: "var(--accent-blue)" },
  EN_ROUTE: { label: "En route", color: "var(--accent-cyan)" },
  RETURNING: { label: "Returning", color: "var(--accent-orange)" },
  OFF_DUTY: { label: "Off duty", color: "var(--text-muted)" },
};
// CAMPUS is the configured home base (a monitored site, or LR Campus when none is set).
const locationKinds = (home: string): Record<string, string> =>
  ({ CAMPUS: `Home base (${home})`, SITE: "Monitored site", TECH: "With a tech", OFFSITE: "Offsite" });
// Mirrors the server rules in ResourceCommands; the server stays authoritative. READY and NOT_READY go anywhere.
const STATUS_LOCATIONS: Record<string, string[]> = {
  READY: ["CAMPUS", "SITE", "TECH", "OFFSITE"], NOT_READY: ["CAMPUS", "SITE", "TECH", "OFFSITE"],
  DEPLOYED: ["SITE", "TECH"], MAINTENANCE: ["CAMPUS", "OFFSITE"],
};

const cardStyle: React.CSSProperties = {
  padding: "1rem", border: "1px solid var(--border-primary)", borderRadius: 8,
  background: "var(--bg-card)", color: "var(--text-primary)",
};
const buttonStyle = (background = "var(--accent-blue)"): React.CSSProperties => ({
  display: "inline-flex", alignItems: "center", justifyContent: "center", gap: 6, padding: "0.5rem 0.75rem",
  border: "1px solid var(--border-primary)", borderRadius: 6, background, color: "#fff",
  fontWeight: 650, fontSize: "0.8rem", cursor: "pointer",
});
const inputStyle: React.CSSProperties = {
  width: "100%", boxSizing: "border-box", padding: "0.5rem 0.6rem", marginTop: "0.25rem",
  border: "1px solid var(--border-primary)", borderRadius: "var(--radius-sm)",
  color: "var(--text-primary)", background: "var(--bg-input)", fontSize: "0.82rem",
};
const thStyle: React.CSSProperties = {
  textAlign: "left", padding: "0.55rem 0.6rem", color: "var(--text-muted)", fontSize: "0.72rem",
  textTransform: "uppercase", letterSpacing: "0.4px", borderBottom: "1px solid var(--border-primary)",
};
const tdStyle: React.CSSProperties = { padding: "0.6rem", borderBottom: "1px solid var(--border-primary)", verticalAlign: "top", fontSize: "0.82rem" };

function Badge({ label, color }: { label: string; color: string }) {
  return <span style={{
    display: "inline-block", padding: "0.15rem 0.5rem", borderRadius: 999, fontSize: "0.72rem", fontWeight: 700,
    color, border: `1px solid ${color}`, whiteSpace: "nowrap",
  }}>{label}</span>;
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return <label style={{ display: "block", color: "var(--text-secondary)", fontSize: "0.76rem" }}>{label}{children}</label>;
}

function Select({ value, onChange, options, label, allLabel }: {
  value: string; onChange: (value: string) => void; options: Record<string, string>; label: string; allLabel?: string;
}) {
  return <select aria-label={label} value={value} onChange={event => onChange(event.target.value)} style={{ ...inputStyle, marginTop: 0, width: "auto" }}>
    {allLabel && <option value="">{allLabel}</option>}
    {Object.entries(options).map(([key, text]) => <option key={key} value={key}>{text}</option>)}
  </select>;
}

const labels = (source: Record<string, { label: string }>) =>
  Object.fromEntries(Object.entries(source).map(([key, value]) => [key, value.label]));

/** Accessible modal shell shared by the equipment and personnel editors. */
function Dialog({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const titleRef = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    titleRef.current?.focus();
    return () => previous?.focus();
  }, []);
  return (
    <div onMouseDown={event => { if (event.target === event.currentTarget) onClose(); }} style={{
      position: "fixed", inset: 0, zIndex: 1100, display: "flex", justifyContent: "center", alignItems: "center",
      padding: "1rem", background: "rgba(0,0,0,0.68)",
    }}>
      <section role="dialog" aria-modal="true" aria-labelledby="resource-dialog-title"
        onKeyDown={event => { if (event.key === "Escape") onClose(); }}
        style={{ ...cardStyle, width: "min(560px, 100%)", maxHeight: "90vh", overflowY: "auto", boxShadow: "0 16px 48px rgba(0,0,0,0.5)" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.9rem" }}>
          <h2 id="resource-dialog-title" ref={titleRef} tabIndex={-1} style={{ margin: 0, fontSize: "1rem" }}>{title}</h2>
          <button type="button" onClick={onClose} aria-label="Close" title="Close" style={{ ...buttonStyle("var(--bg-tertiary)"), padding: "0.35rem" }}><X size={16} /></button>
        </div>
        {children}
      </section>
    </div>
  );
}

function SitePicker({ sites, value, onChange }: { sites: Site[]; value: string; onChange: (value: string) => void }) {
  return <Field label="Site">
    <select required value={value} onChange={event => onChange(event.target.value)} style={inputStyle}>
      <option value="">Select a site…</option>
      {sites.map(site => <option key={site.id} value={site.id}>{site.name}</option>)}
    </select>
  </Field>;
}

/** Shared save/error footer: submits the form and shows the server's message on failure. */
function DialogFooter({ pending, error }: { pending: boolean; error: string }) {
  return <>
    {error && <p role="alert" style={{ margin: "0.8rem 0 0", color: "var(--accent-red)", fontSize: "0.82rem" }}>{error}</p>}
    <div style={{ display: "flex", justifyContent: "flex-end", marginTop: "1rem" }}>
      <button type="submit" disabled={pending} style={buttonStyle("var(--accent-green)")}>
        {pending ? <Loader2 size={14} className="spin" /> : <Save size={14} />}{pending ? "Saving…" : "Save"}
      </button>
    </div>
  </>;
}

function useSave(path: string, queryKeys: string[][], onDone: (message: string) => void) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ id, body }: { id?: number; body: object }) => id ? api.put(`${path}/${id}`, body) : api.post(path, body),
    onSuccess: (_response, { id }) => {
      queryKeys.forEach(queryKey => queryClient.invalidateQueries({ queryKey }));
      onDone(id ? "Changes saved." : "Created.");
    },
  });
}

function EquipmentDialog({ item, sites, techs, home, onClose, onSaved }: {
  item: Equipment | null; sites: Site[]; techs: Personnel[]; home: string; onClose: () => void; onSaved: (message: string) => void;
}) {
  const kinds = locationKinds(home);
  const [form, setForm] = useState({
    name: item?.name ?? "", category: item?.category ?? "MOBILE_GENERATOR", status: item?.status ?? "READY",
    status_description: item?.status_description ?? "", location_kind: item?.location.kind ?? "CAMPUS",
    site_id: item?.location.kind === "SITE" ? String(item.location.site_id ?? "") : "",
    tech_id: item?.location.tech_id ? String(item.location.tech_id) : "",
    offsite_custodian: item?.location.offsite_custodian ?? "",
  });
  const [permanent, setPermanent] = useState(item?.is_permanent ?? false);
  const save = useSave("/resources/equipment", [["resources-equipment"]], message => { onSaved(message); onClose(); });
  const set = (key: keyof typeof form) => (value: string) => setForm(current => ({ ...current, [key]: value }));
  const isPermanent = permanent && form.location_kind === "SITE";
  // Permanently installed equipment is serviced in place, so MAINTENANCE is also allowed there.
  const allowedKinds = STATUS_LOCATIONS[form.status];
  const locationError = allowedKinds.includes(form.location_kind) || (form.status === "MAINTENANCE" && isPermanent) ? "" :
    `${EQUIPMENT_STATUSES[form.status].label} equipment must be ${allowedKinds.map(kind => kinds[kind].toLowerCase()).join(" or ")}`
    + (form.status === "MAINTENANCE" ? ", or permanently installed at its site." : ".");

  const submit = (event: React.FormEvent) => {
    event.preventDefault();
    if (locationError) return;
    save.mutate({ id: item?.id, body: {
      name: form.name, category: form.category, status: form.status, status_description: form.status_description,
      location_kind: form.location_kind,
      site_id: form.location_kind === "SITE" ? Number(form.site_id) : null,
      tech_id: form.location_kind === "TECH" ? Number(form.tech_id) : null,
      offsite_custodian: form.location_kind === "OFFSITE" ? form.offsite_custodian : null,
      is_permanent: isPermanent,
    } });
  };

  return <Dialog title={item ? `Edit ${item.name}` : "Add equipment"} onClose={onClose}>
    <form onSubmit={submit} style={{ display: "grid", gap: "0.75rem" }}>
      <Field label="Name"><input required maxLength={128} value={form.name} onChange={event => set("name")(event.target.value)} style={inputStyle} /></Field>
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "0.75rem" }}>
        <Field label="Category">
          <select value={form.category} onChange={event => set("category")(event.target.value)} style={inputStyle}>
            {Object.entries(CATEGORIES).map(([key, text]) => <option key={key} value={key}>{text}</option>)}
          </select>
        </Field>
        <Field label="Status">
          <select value={form.status} onChange={event => set("status")(event.target.value)} style={inputStyle}>
            {Object.entries(EQUIPMENT_STATUSES).map(([key, { label }]) => <option key={key} value={key}>{label}</option>)}
          </select>
        </Field>
      </div>
      <Field label="Status description (reason for the status)">
        <textarea required maxLength={4000} rows={3} value={form.status_description}
          onChange={event => set("status_description")(event.target.value)} style={{ ...inputStyle, resize: "vertical" }} />
      </Field>
      <Field label="Location">
        <select value={form.location_kind} onChange={event => set("location_kind")(event.target.value)} style={inputStyle}
          aria-invalid={Boolean(locationError)} aria-describedby={locationError ? "equipment-location-error" : undefined}>
          {Object.entries(kinds).map(([key, text]) => <option key={key} value={key}>{text}</option>)}
        </select>
        {locationError && <span id="equipment-location-error" role="alert" style={{ display: "block", marginTop: "0.2rem", color: "var(--accent-red)" }}>{locationError}</span>}
      </Field>
      {form.location_kind === "SITE" && <>
        <SitePicker sites={sites} value={form.site_id} onChange={set("site_id")} />
        <label style={{ display: "flex", alignItems: "center", gap: 8, color: "var(--text-secondary)", fontSize: "0.8rem" }}>
          <input type="checkbox" checked={permanent} onChange={event => setPermanent(event.target.checked)} />
          Permanently installed at this site
        </label>
      </>}
      {form.location_kind === "TECH" && <Field label="Tech (equipment follows the tech's site)">
        <select required value={form.tech_id} onChange={event => set("tech_id")(event.target.value)} style={inputStyle}>
          <option value="">Select a tech…</option>
          {techs.map(tech => <option key={tech.id} value={tech.id}>{tech.name} — {tech.site_name}</option>)}
        </select>
      </Field>}
      {form.location_kind === "OFFSITE" && <Field label="Custodian (who controls it)">
        <input required maxLength={255} value={form.offsite_custodian} placeholder="Vendor or owner"
          onChange={event => set("offsite_custodian")(event.target.value)} style={inputStyle} />
      </Field>}
      <DialogFooter pending={save.isPending} error={save.isError ? getApiErrorMessage(save.error, "Equipment could not be saved.") : ""} />
    </form>
  </Dialog>;
}

function PersonnelDialog({ item, sites, home, onClose, onSaved }: {
  item: Personnel | null; sites: Site[]; home: string; onClose: () => void; onSaved: (message: string) => void;
}) {
  const [form, setForm] = useState({
    name: item?.name ?? "", contact: item?.contact ?? "", status: item?.status ?? "AVAILABLE",
    site_kind: item?.site_kind ?? "CAMPUS", site_id: item?.site_kind === "SITE" && item.site_id ? String(item.site_id) : "",
  });
  // Equipment shows its holder's site, so a tech change refreshes both lists.
  const save = useSave("/resources/personnel", [["resources-personnel"], ["resources-equipment"]], message => { onSaved(message); onClose(); });
  const set = (key: keyof typeof form) => (value: string) => setForm(current => ({ ...current, [key]: value }));

  const submit = (event: React.FormEvent) => {
    event.preventDefault();
    save.mutate({ id: item?.id, body: { ...form, site_id: form.site_kind === "SITE" ? Number(form.site_id) : null } });
  };

  return <Dialog title={item ? `Edit ${item.name}` : "Add tech"} onClose={onClose}>
    <form onSubmit={submit} style={{ display: "grid", gap: "0.75rem" }}>
      <Field label="Name"><input required maxLength={128} value={form.name} onChange={event => set("name")(event.target.value)} style={inputStyle} /></Field>
      <Field label="Contact (phone, email, etc.)"><input required maxLength={255} value={form.contact} onChange={event => set("contact")(event.target.value)} style={inputStyle} /></Field>
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "0.75rem" }}>
        <Field label="Status">
          <select value={form.status} onChange={event => set("status")(event.target.value)} style={inputStyle}>
            {Object.entries(PERSONNEL_STATUSES).map(([key, { label }]) => <option key={key} value={key}>{label}</option>)}
          </select>
        </Field>
        <Field label="Working at, or heading to/from">
          <select value={form.site_kind} onChange={event => set("site_kind")(event.target.value)} style={inputStyle}>
            <option value="CAMPUS">Home base ({home})</option>
            <option value="SITE">Monitored site</option>
          </select>
        </Field>
      </div>
      {form.site_kind === "SITE" && <SitePicker sites={sites} value={form.site_id} onChange={set("site_id")} />}
      <DialogFooter pending={save.isPending} error={save.isError ? getApiErrorMessage(save.error, "Tech could not be saved.") : ""} />
    </form>
  </Dialog>;
}

function QueryState({ query, label }: { query: { isLoading: boolean; isError: boolean; error: unknown; refetch: () => void }; label: string }) {
  if (query.isLoading) return <div role="status" style={{ padding: "1.5rem", color: "var(--text-muted)" }}><Loader2 size={15} className="spin" /> Loading {label}…</div>;
  if (!query.isError) return null;
  return <div role="alert" style={{ padding: "1rem", color: "var(--accent-red)", fontSize: "0.82rem" }}>
    {getApiErrorMessage(query.error, `${label} could not be loaded.`)}
    <button type="button" onClick={() => query.refetch()} style={{ ...buttonStyle(), marginLeft: "0.75rem" }}><RefreshCw size={14} /> Retry</button>
  </div>;
}

/** Resource Management: equipment and field technicians. Everyone with the page grant can view; administrators edit. */
export function ResourcesPage() {
  const { user } = useAuth();
  const canEdit = isAdministrator(user);
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<"equipment" | "personnel">("equipment");
  const [notice, setNotice] = useState<{ kind: "ok" | "error"; text: string } | null>(null);
  const [editing, setEditing] = useState<{ type: "equipment"; item: Equipment | null } | { type: "personnel"; item: Personnel | null } | null>(null);
  const [search, setSearch] = useState("");
  const [equipmentFilter, setEquipmentFilter] = useState({ status: "", category: "", location: "" });
  const [personnelFilter, setPersonnelFilter] = useState({ status: "", site: "" });

  const equipmentQuery = useQuery({ queryKey: ["resources-equipment"], queryFn: () => api.get<Equipment[]>("/resources/equipment").then(r => r.data) });
  const personnelQuery = useQuery({ queryKey: ["resources-personnel"], queryFn: () => api.get<Personnel[]>("/resources/personnel").then(r => r.data) });
  const homeQuery = useQuery({ queryKey: ["resources-home-base"], queryFn: () => api.get<HomeBase>("/resources/home-base").then(r => r.data) });
  const home = homeQuery.data?.name ?? "LR Campus";
  // The edit dialogs' site picker; only administrators can edit.
  const sitesQuery = useQuery({
    queryKey: ["admin-locations"], enabled: canEdit,
    queryFn: () => api.get<Site[]>("/admin/location").then(r => r.data.filter(site => site.name).sort((a, b) => a.name!.localeCompare(b.name!))),
  });

  const remove = useMutation({
    mutationFn: ({ type, id }: { type: string; id: number }) => api.delete(`/resources/${type}/${id}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["resources-equipment"] });
      queryClient.invalidateQueries({ queryKey: ["resources-personnel"] });
      setNotice({ kind: "ok", text: "Deleted." });
    },
    onError: error => setNotice({ kind: "error", text: getApiErrorMessage(error, "The record could not be deleted.") }),
  });
  const confirmDelete = (type: "equipment" | "personnel", id: number, name: string) => {
    const held = type === "personnel" ? heldCount(id) : 0;
    const note = held ? ` The ${held} item(s) they hold will return to the home base (${home}); deployed items become Not ready.` : "";
    if (window.confirm(`Delete ${name}?${note} This cannot be undone.`)) remove.mutate({ type, id });
  };

  const term = search.trim().toLowerCase();
  const equipment = useMemo(() => (equipmentQuery.data ?? []).filter(item =>
    (!equipmentFilter.status || item.status === equipmentFilter.status)
    && (!equipmentFilter.category || item.category === equipmentFilter.category)
    && (!equipmentFilter.location || item.location.kind === equipmentFilter.location)
    && (!term || [item.name, item.status_description, item.location.label].some(text => text.toLowerCase().includes(term)))),
  [equipmentQuery.data, equipmentFilter, term]);
  const personnel = useMemo(() => (personnelQuery.data ?? []).filter(item =>
    (!personnelFilter.status || item.status === personnelFilter.status)
    && (!personnelFilter.site || item.site_kind === personnelFilter.site)
    && (!term || [item.name, item.contact, item.site_name].some(text => text.toLowerCase().includes(term)))),
  [personnelQuery.data, personnelFilter, term]);
  const heldCount = (techId: number) => (equipmentQuery.data ?? []).filter(item => item.location.tech_id === techId).length;

  const tabButton = (key: typeof tab, label: string, Icon: typeof Truck, count?: number) => (
    <button type="button" onClick={() => { setTab(key); setNotice(null); }} aria-pressed={tab === key} style={{
      ...buttonStyle(tab === key ? "var(--accent-blue)" : "var(--bg-card)"), color: tab === key ? "#fff" : "var(--text-secondary)",
    }}><Icon size={15} />{label}{count !== undefined && ` (${count})`}</button>
  );
  const updated = (at: string, by: string | null) =>
    <span style={{ color: "var(--text-muted)", fontSize: "0.74rem" }}>{formatInChicago(at)}{by && <><br />{by}</>}</span>;
  const rowActions = (type: "equipment" | "personnel", item: Equipment | Personnel) => canEdit && <td style={{ ...tdStyle, whiteSpace: "nowrap" }}>
    <button type="button" title={`Edit ${item.name}`} aria-label={`Edit ${item.name}`}
      onClick={() => setEditing(type === "equipment" ? { type, item: item as Equipment } : { type, item: item as Personnel })}
      style={{ ...buttonStyle("var(--bg-tertiary)"), padding: "0.35rem", marginRight: 6 }}><Pencil size={14} /></button>
    <button type="button" title={`Delete ${item.name}`} aria-label={`Delete ${item.name}`} disabled={remove.isPending}
      onClick={() => confirmDelete(type, item.id, item.name)} style={{ ...buttonStyle("var(--accent-red)"), padding: "0.35rem" }}><Trash2 size={14} /></button>
  </td>;

  return <main style={{ padding: "1.4rem", maxWidth: 1200, margin: "0 auto", color: "var(--text-primary)" }}>
    <header style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", gap: "1rem", flexWrap: "wrap", marginBottom: "1rem" }}>
      <div>
        <h1 style={{ display: "flex", alignItems: "center", gap: 8, margin: 0, fontSize: "1.35rem" }}><Boxes size={22} />Resource Management</h1>
        <p style={{ margin: "0.35rem 0 0", color: "var(--text-muted)", fontSize: "0.8rem" }}>
          Generators, replacement equipment, and field technicians. Equipment held by a tech always shows the tech's current site.
          {!canEdit && " Only administrators can make changes."}
        </p>
      </div>
      <div style={{ ...cardStyle, padding: "0.6rem 0.8rem", fontSize: "0.8rem", display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
        <Home size={15} aria-hidden /><strong>Home base:</strong>
        <span>{home}</span> <span style={{ color: "var(--text-muted)" }}>(change in Settings → Facilities)</span>
      </div>
    </header>

    <nav aria-label="Resource sections" style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: "1rem" }}>
      {tabButton("equipment", "Equipment", Truck, equipmentQuery.data?.length)}
      {tabButton("personnel", "Personnel", HardHat, personnelQuery.data?.length)}
    </nav>

    {notice && <div role={notice.kind === "error" ? "alert" : "status"} style={{
      ...cardStyle, padding: "0.6rem 0.8rem", marginBottom: "1rem", fontSize: "0.82rem",
      borderColor: notice.kind === "error" ? "var(--accent-red)" : "var(--accent-green)",
      color: notice.kind === "error" ? "var(--accent-red)" : "var(--accent-green)",
    }}>{notice.text}</div>}

    <section style={cardStyle}>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginBottom: "0.75rem" }}>
        <input type="search" aria-label="Search" placeholder="Search…" value={search} onChange={event => setSearch(event.target.value)}
          style={{ ...inputStyle, marginTop: 0, width: 220 }} />
        {tab === "equipment" ? <>
          <Select label="Filter by status" allLabel="All statuses" value={equipmentFilter.status} options={labels(EQUIPMENT_STATUSES)}
            onChange={status => setEquipmentFilter(current => ({ ...current, status }))} />
          <Select label="Filter by category" allLabel="All categories" value={equipmentFilter.category} options={CATEGORIES}
            onChange={category => setEquipmentFilter(current => ({ ...current, category }))} />
          <Select label="Filter by location" allLabel="All locations" value={equipmentFilter.location} options={locationKinds(home)}
            onChange={location => setEquipmentFilter(current => ({ ...current, location }))} />
        </> : <>
          <Select label="Filter by status" allLabel="All statuses" value={personnelFilter.status} options={labels(PERSONNEL_STATUSES)}
            onChange={status => setPersonnelFilter(current => ({ ...current, status }))} />
          <Select label="Filter by location" allLabel="All locations" value={personnelFilter.site} options={{ CAMPUS: `Home base (${home})`, SITE: "Monitored site" }}
            onChange={site => setPersonnelFilter(current => ({ ...current, site }))} />
        </>}
        {canEdit && <button type="button" onClick={() => { setNotice(null); setEditing({ type: tab, item: null } as typeof editing); }}
          style={{ ...buttonStyle(), marginLeft: "auto" }}><Plus size={14} />{tab === "equipment" ? "Add equipment" : "Add tech"}</button>}
      </div>

      {tab === "equipment" ? <>
        <QueryState query={equipmentQuery} label="Equipment" />
        {equipmentQuery.isSuccess && <div style={{ overflowX: "auto" }}><table style={{ width: "100%", borderCollapse: "collapse" }}>
          <thead><tr>
            <th style={thStyle}>Name</th><th style={thStyle}>Category</th><th style={thStyle}>Status</th>
            <th style={thStyle}>Location</th><th style={thStyle}>Updated</th>{canEdit && <th style={thStyle}>Actions</th>}
          </tr></thead>
          <tbody>
            {equipment.map(item => <tr key={item.id}>
              <td style={{ ...tdStyle, fontWeight: 650 }}>{item.name}</td>
              <td style={tdStyle}>{CATEGORIES[item.category] ?? item.category}</td>
              <td style={tdStyle}>
                <Badge {...(EQUIPMENT_STATUSES[item.status] ?? { label: item.status, color: "var(--text-muted)" })} />
                <div style={{ marginTop: 4, color: "var(--text-secondary)", fontSize: "0.76rem", whiteSpace: "pre-wrap" }}>{item.status_description}</div>
              </td>
              <td style={tdStyle}>{item.location.label}</td>
              <td style={tdStyle}>{updated(item.updated_at, item.updated_by)}</td>
              {rowActions("equipment", item)}
            </tr>)}
            {equipment.length === 0 && <tr><td colSpan={6} style={{ ...tdStyle, color: "var(--text-muted)" }}>
              {equipmentQuery.data.length ? "No equipment matches the filters." : "No equipment yet."}</td></tr>}
          </tbody>
        </table></div>}
      </> : <>
        <QueryState query={personnelQuery} label="Personnel" />
        {personnelQuery.isSuccess && <div style={{ overflowX: "auto" }}><table style={{ width: "100%", borderCollapse: "collapse" }}>
          <thead><tr>
            <th style={thStyle}>Name</th><th style={thStyle}>Contact</th><th style={thStyle}>Status</th>
            <th style={thStyle}>Location</th><th style={thStyle}>Equipment held</th><th style={thStyle}>Updated</th>
            {canEdit && <th style={thStyle}>Actions</th>}
          </tr></thead>
          <tbody>
            {personnel.map(item => <tr key={item.id}>
              <td style={{ ...tdStyle, fontWeight: 650 }}>{item.name}</td>
              <td style={tdStyle}>{item.contact}</td>
              <td style={tdStyle}><Badge {...(PERSONNEL_STATUSES[item.status] ?? { label: item.status, color: "var(--text-muted)" })} /></td>
              <td style={tdStyle}>{item.site_name}</td>
              <td style={tdStyle}>{heldCount(item.id)}</td>
              <td style={tdStyle}>{updated(item.updated_at, item.updated_by)}</td>
              {rowActions("personnel", item)}
            </tr>)}
            {personnel.length === 0 && <tr><td colSpan={7} style={{ ...tdStyle, color: "var(--text-muted)" }}>
              {personnelQuery.data.length ? "No techs match the filters." : "No techs yet."}</td></tr>}
          </tbody>
        </table></div>}
      </>}
    </section>

    {editing?.type === "equipment" && <EquipmentDialog item={editing.item} sites={sitesQuery.data ?? []} techs={personnelQuery.data ?? []} home={home}
      onClose={() => setEditing(null)} onSaved={text => setNotice({ kind: "ok", text })} />}
    {editing?.type === "personnel" && <PersonnelDialog item={editing.item} sites={sitesQuery.data ?? []} home={home}
      onClose={() => setEditing(null)} onSaved={text => setNotice({ kind: "ok", text })} />}
  </main>;
}
