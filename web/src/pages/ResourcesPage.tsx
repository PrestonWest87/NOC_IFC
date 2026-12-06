import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, AlertTriangle, Boxes, CheckCircle2, Gauge, MoreHorizontal, HardHat, Home, Loader2, MapPin, Pencil, Plus, RefreshCw, Save, Send, Trash2, Truck, Users, X } from "lucide-react";
import { ScatterplotLayer } from "@deck.gl/layers";
import type { MapViewState, PickingInfo } from "@deck.gl/core";
import "maplibre-gl/dist/maplibre-gl.css";
import { ConusMap } from "../components/ConusMap";
import { MapContainer } from "../components/MapContainer";
import api, { getApiErrorMessage } from "../utils/api";
import { useAuth } from "../utils/AuthContext";
import { hasActionPermission } from "../utils/permissions";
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
/** A fiber site from /resources/sites with its AIOps health. */
type ResourceSite = {
  id: number; name: string; lat: number | null; lon: number | null; loc_type: string | null;
  status: "up" | "down" | "needs_response" | "ticketed"; alert_count: number; under_maintenance: boolean;
};
type HomeBase = { site_id: number | null; name: string };

const ALLOCATE = "Action: Allocate Resources";
const MANAGE = "Action: Manage Resources";
const ARKANSAS_VIEW: MapViewState = { latitude: 34.85, longitude: -92.4, zoom: 6.7, pitch: 0 };
// Same palette as the AIOps Active Board map.
const SITE_STATUS: Record<ResourceSite["status"], { label: string; color: [number, number, number, number]; swatch: string }> = {
  up: { label: "Up / Clear", color: [34, 197, 94, 220], swatch: "#22c55e" },
  down: { label: "Down / Action Required", color: [239, 68, 68, 220], swatch: "#ef4444" },
  needs_response: { label: "Needs Field Response", color: [248, 250, 252, 235], swatch: "#f8fafc" },
  ticketed: { label: "Ticket Sent", color: [168, 85, 247, 230], swatch: "#a855f7" },
};
const POLL_MS = 30_000;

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
          <input type="checkbox" className="searchable-multi-select-checkbox" checked={permanent} onChange={event => setPermanent(event.target.checked)} />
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

/** Resource Management tab: equipment and technician records. Everyone with the page grant can view; Manage Resources edits. */
function ManagementTab({ sites, home }: { sites: Site[]; home: string }) {
  const { user } = useAuth();
  const canEdit = hasActionPermission(user, MANAGE);
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<"equipment" | "personnel">("equipment");
  const [notice, setNotice] = useState<{ kind: "ok" | "error"; text: string } | null>(null);
  const [editing, setEditing] = useState<{ type: "equipment"; item: Equipment | null } | { type: "personnel"; item: Personnel | null } | null>(null);
  const [search, setSearch] = useState("");
  const [equipmentFilter, setEquipmentFilter] = useState({ status: "", category: "", location: "" });
  const [personnelFilter, setPersonnelFilter] = useState({ status: "", site: "" });

  const equipmentQuery = useQuery({ queryKey: ["resources-equipment"], queryFn: () => api.get<Equipment[]>("/resources/equipment").then(r => r.data) });
  const personnelQuery = useQuery({ queryKey: ["resources-personnel"], queryFn: () => api.get<Personnel[]>("/resources/personnel").then(r => r.data) });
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

  return <>
    {!canEdit && <p style={{ margin: "0 0 0.75rem", color: "var(--text-muted)", fontSize: "0.8rem" }}>Only users with Manage Resources can make changes.</p>}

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

    {editing?.type === "equipment" && <EquipmentDialog item={editing.item} sites={sites} techs={personnelQuery.data ?? []} home={home}
      onClose={() => setEditing(null)} onSaved={text => setNotice({ kind: "ok", text })} />}
    {editing?.type === "personnel" && <PersonnelDialog item={editing.item} sites={sites} home={home}
      onClose={() => setEditing(null)} onSaved={text => setNotice({ kind: "ok", text })} />}
  </>;
}

/** Fiber site a tech or equipment item is at (a tech's site for equipment they carry); null when at the home base or offsite. */
const equipmentSiteId = (item: Equipment) => item.location.site_kind === "SITE" ? item.location.site_id : null;
const personnelSiteId = (tech: Personnel) => tech.site_kind === "SITE" ? tech.site_id : null;

type Assignment =
  | { type: "equipment"; id: number; body: { status: string; status_description: string; location_kind: string; site_id?: number | null; tech_id?: number | null } }
  | { type: "personnel"; id: number; body: { status: string; site_kind: string; site_id?: number | null } };

function Panel({ title, icon: Icon, count, children }: { title: string; icon: typeof Truck; count: number; children: ReactNode }) {
  return <section style={{ ...cardStyle, padding: "0.7rem 0.8rem", flex: 1, minHeight: 0, display: "flex", flexDirection: "column" }}>
    <h3 style={{ margin: "0 0 0.4rem", fontSize: "0.9rem", display: "flex", alignItems: "center", gap: 6 }}><Icon size={15} />{title} ({count})</h3>
    <div style={{ flex: 1, overflowY: "auto", borderTop: "1px solid var(--border-primary)" }}>{children}</div>
  </section>;
}

function PanelRow({ primary, secondary, badge }: { primary: string; secondary: string; badge?: ReactNode }) {
  return <div style={{ display: "flex", justifyContent: "space-between", gap: 8, padding: "0.35rem 0", borderBottom: "1px solid var(--border-primary)", fontSize: "0.76rem" }}>
    <div style={{ minWidth: 0 }}>
      <div style={{ fontWeight: 650 }}>{primary}</div>
      <div style={{ color: "var(--text-muted)", overflow: "hidden", textOverflow: "ellipsis" }}>{secondary}</div>
    </div>
    {badge}
  </div>;
}

const Empty = ({ text }: { text: string }) => <div style={{ padding: "0.8rem 0", color: "var(--text-muted)", fontSize: "0.76rem", textAlign: "center" }}>{text}</div>;

/** "⋯" button with a small action menu. Escape, an outside click, or choosing an action closes it. */
function RowMenu({ label, actions, disabled }: { label: string; actions: [string, () => void][]; disabled: boolean }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (event: MouseEvent) => { if (!ref.current?.contains(event.target as Node)) setOpen(false); };
    document.addEventListener("mousedown", close);
    ref.current?.querySelector<HTMLButtonElement>("[role=menuitem]")?.focus();
    return () => document.removeEventListener("mousedown", close);
  }, [open]);
  return <div ref={ref} style={{ position: "relative", flex: "none" }}
    onKeyDown={event => { if (event.key === "Escape" && open) { event.stopPropagation(); setOpen(false); ref.current?.querySelector("button")?.focus(); } }}>
    <button type="button" aria-label={label} title={label} aria-haspopup="menu" aria-expanded={open} disabled={disabled}
      onClick={() => setOpen(current => !current)} style={{
        display: "inline-flex", alignItems: "center", justifyContent: "center", width: 28, height: 28, padding: 0,
        border: "1px solid var(--border-primary)", borderRadius: 6, cursor: "pointer",
        background: open ? "var(--bg-tertiary)" : "transparent", color: "var(--text-secondary)",
      }}><MoreHorizontal size={16} /></button>
    {open && <div role="menu" aria-label={label} style={{
      position: "absolute", right: 0, top: "calc(100% + 4px)", zIndex: 30, minWidth: 220, padding: 4,
      background: "var(--bg-tertiary)", border: "1px solid var(--border-primary)", borderRadius: 8, boxShadow: "0 10px 30px rgba(0,0,0,0.45)",
    }}>
      {actions.map(([text, action]) => <button key={text} type="button" role="menuitem"
        onClick={() => { setOpen(false); action(); }}
        onMouseEnter={event => { event.currentTarget.style.background = "var(--bg-card-hover)"; }}
        onMouseLeave={event => { event.currentTarget.style.background = "transparent"; }}
        style={{ display: "block", width: "100%", textAlign: "left", padding: "0.45rem 0.6rem", border: 0, borderRadius: 5,
          background: "transparent", color: "var(--text-primary)", fontSize: "0.78rem", cursor: "pointer" }}>{text}</button>)}
    </div>}
  </div>;
}

/** One tech or equipment line in Active Assignments: name and status, a note underneath, and a ⋯ action menu. */
function AssignmentRow({ icon: Icon, name, title, status, note, actions, disabled }: {
  icon: typeof Truck; name: string; title?: string; status: { label: string; color: string }; note: string;
  actions: [string, () => void][]; disabled: boolean;
}) {
  return <div title={title} style={{ display: "flex", alignItems: "center", gap: 8, padding: "0.45rem 0.25rem", borderTop: "1px solid var(--border-primary)" }}>
    <Icon size={15} aria-hidden style={{ flex: "none", color: "var(--text-secondary)" }} />
    <div style={{ flex: 1, minWidth: 0 }}>
      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
        <span style={{ fontWeight: 650, fontSize: "0.82rem", color: "var(--text-primary)" }}>{name}</span>
        <Badge {...status} />
      </div>
      {note && <div style={{ color: "var(--text-secondary)", fontSize: "0.74rem", marginTop: 2 }}>{note}</div>}
    </div>
    {actions.length > 0 && <RowMenu label={`Update ${name}`} actions={actions} disabled={disabled} />}
  </div>;
}

/**
 * Allocation Board: fiber-site health map beside the deployed/ready equipment and personnel panels, and the
 * Resource Assignment form below. Viewing needs the page grant; changes need Allocate or Manage Resources.
 */
function AllocationBoard({ sites, home, equipment, personnel }: { sites: ResourceSite[]; home: string; equipment: Equipment[]; personnel: Personnel[] }) {
  const { user } = useAuth();
  const canAllocate = hasActionPermission(user, ALLOCATE) || hasActionPermission(user, MANAGE);
  const queryClient = useQueryClient();
  const [selectedSite, setSelectedSite] = useState("");
  const [techIds, setTechIds] = useState<number[]>([]);
  const [equipmentIds, setEquipmentIds] = useState<number[]>([]);
  const [carrier, setCarrier] = useState("");
  const [note, setNote] = useState("");
  const [techSearch, setTechSearch] = useState("");
  const [equipmentSearch, setEquipmentSearch] = useState("");
  const [managing, setManaging] = useState<number | null>(null);
  const formRef = useRef<HTMLFormElement>(null);
  const [notice, setNotice] = useState<{ kind: "ok" | "error"; text: string } | null>(null);

  const siteName = (id: number | null | undefined) => sites.find(site => site.id === id)?.name ?? `Site ${id}`;
  const deployed = equipment.filter(item => item.status === "DEPLOYED");
  const ready = equipment.filter(item => item.status === "READY" && !item.is_permanent);
  const onDuty = personnel.filter(tech => tech.status !== "OFF_DUTY");
  const target = sites.find(site => String(site.id) === selectedSite);

  // Resources at each fiber site; permanently installed equipment is part of the site, not an assignment.
  const assignments = useMemo(() => {
    const bySite = new Map<number, { techs: Personnel[]; items: Equipment[] }>();
    const at = (id: number) => bySite.get(id) ?? bySite.set(id, { techs: [], items: [] }).get(id)!;
    personnel.forEach(tech => { const id = personnelSiteId(tech); if (id != null) at(id).techs.push(tech); });
    equipment.forEach(item => { const id = equipmentSiteId(item); if (id != null && !item.is_permanent) at(id).items.push(item); });
    return [...bySite.entries()].sort(([a], [b]) => siteName(a).localeCompare(siteName(b)));
  }, [personnel, equipment, sites]);

  const assign = useMutation({
    // ponytail: one request per record, not atomic; a mid-batch failure leaves earlier changes in place and is reported.
    mutationFn: async (changes: Assignment[]) => {
      for (const change of changes) await api.put(`/resources/${change.type}/${change.id}/assignment`, change.body);
    },
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: ["resources-equipment"] });
      queryClient.invalidateQueries({ queryKey: ["resources-personnel"] });
    },
    onError: error => setNotice({ kind: "error", text: getApiErrorMessage(error, "The assignment could not be saved.") }),
  });
  const run = (changes: Assignment[], text: string, after: () => void) => {
    setNotice(null);
    assign.mutate(changes, { onSuccess: () => { setNotice({ kind: "ok", text }); after?.(); } });
  };

  const allocate = (event: React.FormEvent) => {
    event.preventDefault();
    if (!target || (techIds.length === 0 && equipmentIds.length === 0)) return;
    const description = note.trim() || `Allocated to ${target.name}`;
    run([
      // Techs first so equipment assigned to a tech already resolves to the target site.
      ...techIds.map(id => ({ type: "personnel" as const, id, body: { status: "EN_ROUTE", site_kind: "SITE", site_id: target.id } })),
      ...equipmentIds.map(id => ({ type: "equipment" as const, id, body: carrier
        ? { status: "DEPLOYED", status_description: description, location_kind: "TECH", tech_id: Number(carrier) }
        : { status: "DEPLOYED", status_description: description, location_kind: "SITE", site_id: target.id } })),
    ], `Allocated to ${target.name}.`, () => { setTechIds([]); setEquipmentIds([]); setCarrier(""); setNote(""); });
  };

  // Close-out actions. Equipment carried by a tech follows the tech, so moving the tech moves it too.
  // ponytail: returned equipment comes back READY; whether it should need a check first (NOT_READY) is still open.
  const carriedBy = (tech: Personnel) => equipment.filter(item => item.location.tech_id === tech.id);
  const returnItem = (item: Equipment, from: string): Assignment =>
    ({ type: "equipment", id: item.id, body: { status: "READY", status_description: `Returned to ${home} from ${from}`, location_kind: "CAMPUS" } });
  const leaveItem = (item: Equipment, siteId: number, text: string): Assignment =>
    ({ type: "equipment", id: item.id, body: { status: "DEPLOYED", status_description: text, location_kind: "SITE", site_id: siteId } });
  const techTo = (tech: Personnel, status: string, siteId: number): Assignment =>
    ({ type: "personnel", id: tech.id, body: { status, site_kind: "SITE", site_id: siteId } });
  const noop = () => undefined;
  const arrived = (tech: Personnel, siteId: number) => run([techTo(tech, "ON_SITE", siteId)], `${tech.name} is on site.`, noop);
  const headingBack = (tech: Personnel, siteId: number, name: string, leaveEquipment: boolean) => run([
    ...(leaveEquipment ? carriedBy(tech).map(item => leaveItem(item, siteId, `Left at ${name} by ${tech.name}`)) : []),
    techTo(tech, "RETURNING", siteId),
  ], `${tech.name} is heading back${leaveEquipment && carriedBy(tech).length ? "; equipment left at site" : ""}.`, noop);
  const backAtBase = (tech: Personnel, from: string) => run([
    ...carriedBy(tech).map(item => returnItem(item, from)),
    { type: "personnel", id: tech.id, body: { status: "AVAILABLE", site_kind: "CAMPUS" } },
  ], `${tech.name} is back at ${home}.`, noop);
  const clearSite = (siteId: number, name: string, techs: Personnel[]) => run(
    techs.filter(tech => tech.status !== "RETURNING").map(tech => techTo(tech, "RETURNING", siteId)),
    `${name} cleared: techs heading back; equipment left there stays deployed until picked up.`, noop);
  const pickUp = (item: Equipment, tech: Personnel) => run([{ type: "equipment", id: item.id,
    body: { status: "DEPLOYED", status_description: `Picked up by ${tech.name}`, location_kind: "TECH", tech_id: tech.id } }], `${tech.name} picked up ${item.name}.`, noop);

  /** Rows for the techs and equipment at one site, with their action menus; shared by the cards and the site dialog. */
  const siteRows = (id: number, techs: Personnel[], items: Equipment[]) => {
    const name = siteName(id);
    const present = techs.filter(tech => tech.status !== "RETURNING");
    return [
    ...techs.map(tech => {
      const carrying = carriedBy(tech);
      const actions: [string, () => void][] = [
        ...(tech.status === "EN_ROUTE" ? [["Arrived", () => arrived(tech, id)] as [string, () => void]] : []),
        ...(tech.status === "RETURNING" ? [] : carrying.length
          ? [["Heading back, leave equipment", () => headingBack(tech, id, name, true)], ["Heading back, take equipment", () => headingBack(tech, id, name, false)]] as [string, () => void][]
          : [["Heading back", () => headingBack(tech, id, name, false)]] as [string, () => void][]),
        ["Back at base", () => backAtBase(tech, name)],
      ];
      return <AssignmentRow key={`t${tech.id}`} icon={HardHat} name={tech.name} title={tech.contact}
        status={PERSONNEL_STATUSES[tech.status] ?? { label: tech.status, color: "var(--text-muted)" }}
        note={carrying.length ? `carrying ${carrying.map(item => item.name).join(", ")}` : ""}
        actions={canAllocate ? actions : []} disabled={assign.isPending} />;
    }),
    ...items.map(item => {
      const actions: [string, () => void][] = [
        ...(item.location.kind === "TECH" ? [["Leave at site", () => run([leaveItem(item, id, `Left at ${name}`)], `${item.name} left at ${name}.`, noop)]] as [string, () => void][] : []),
        ...(item.location.kind === "SITE" ? present.map(tech => [`Pick up with ${tech.name}`, () => pickUp(item, tech)] as [string, () => void]) : []),
        ["Return to base", () => run([returnItem(item, name)], `${item.name} returned to ${home}.`, noop)],
      ];
      return <AssignmentRow key={`e${item.id}`} icon={Truck} name={item.name}
        status={EQUIPMENT_STATUSES[item.status] ?? { label: item.status, color: "var(--text-muted)" }}
        note={item.location.kind === "TECH" ? `with ${item.location.tech_name}` : present.length ? "" : "awaiting pickup"}
        actions={canAllocate ? actions : []} disabled={assign.isPending} />;
    })
    ];
  };

  const layers = useMemo(() => {
    const placed = sites.filter(site => site.lat != null && site.lon != null);
    const staffed = new Set(assignments.map(([id]) => id));
    return [
      new ScatterplotLayer<ResourceSite>({
        id: "resource-sites", data: placed, pickable: true, stroked: true,
        getPosition: site => [site.lon!, site.lat!],
        getFillColor: site => SITE_STATUS[site.status].color,
        getRadius: site => site.status === "up" ? 2000 : 4000, radiusMinPixels: 4, radiusMaxPixels: 15,
        getLineColor: site => site.under_maintenance ? [59, 130, 246, 255] : [255, 255, 255, 220],
        getLineWidth: site => site.under_maintenance ? 4 : 1, lineWidthUnits: "pixels",
      }),
      // Orange ring: resources assigned here. Yellow ring: site cleared but resources still there. Cyan ring: the allocation target.
      new ScatterplotLayer<ResourceSite>({
        id: "resource-assigned", data: placed.filter(site => staffed.has(site.id)), stroked: true, filled: false,
        getPosition: site => [site.lon!, site.lat!], getRadius: 6500, radiusMinPixels: 9, radiusMaxPixels: 22,
        getLineColor: site => site.status === "up" ? [234, 179, 8, 255] : [249, 115, 22, 255], getLineWidth: 3, lineWidthUnits: "pixels",
      }),
      new ScatterplotLayer<ResourceSite>({
        id: "resource-target", data: placed.filter(site => String(site.id) === selectedSite), stroked: true, filled: false,
        getPosition: site => [site.lon!, site.lat!], getRadius: 9000, radiusMinPixels: 13, radiusMaxPixels: 28,
        getLineColor: [34, 211, 238, 255], getLineWidth: 3, lineWidthUnits: "pixels",
      }),
    ];
  }, [sites, assignments, selectedSite]);

  const tooltip = (info: PickingInfo<ResourceSite>) => {
    const site = info.object;
    if (!site || info.layer?.id !== "resource-sites") return null;
    const here = assignments.find(([id]) => id === site.id)?.[1];
    return { text: [
      site.name, `${SITE_STATUS[site.status].label} · ${site.alert_count} unresolved alert(s)`,
      site.under_maintenance ? "Under maintenance" : "",
      here?.techs.length ? `Techs: ${here.techs.map(tech => `${tech.name} (${PERSONNEL_STATUSES[tech.status]?.label ?? tech.status})`).join(", ")}` : "",
      here?.items.length ? `Equipment: ${here.items.map(item => item.name).join(", ")}` : "",
      "Click to manage this site",
    ].filter(Boolean).join("\n") };
  };

  const toggle = (list: number[], set: (next: number[]) => void, id: number) => set(list.includes(id) ? list.filter(value => value !== id) : [...list, id]);
  // Filters only what is shown; selections stay checked while hidden.
  const matches = (term: string, ...texts: (string | undefined)[]) =>
    !term.trim() || texts.some(text => text?.toLowerCase().includes(term.trim().toLowerCase()));
  const shownTechs = onDuty.filter(tech => matches(techSearch, tech.name, PERSONNEL_STATUSES[tech.status]?.label, tech.site_name, tech.contact));
  const shownEquipment = ready.filter(item => matches(equipmentSearch, item.name, CATEGORIES[item.category], item.location.label));
  const searchBox = (label: string, value: string, set: (value: string) => void) =>
    <input type="search" aria-label={label} placeholder="Search…" value={value} onChange={event => set(event.target.value)} style={{ ...inputStyle, marginBottom: 6 }} />;
  const checkList: React.CSSProperties = { ...inputStyle, height: 340, overflowY: "auto", display: "grid", alignContent: "start", gap: 4 };

  return <>
    <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) minmax(0, 1fr)", gap: "1rem", marginBottom: "1rem" }}>
      <MapContainer height="600px">
        <ConusMap layers={layers} initialViewState={ARKANSAS_VIEW} style={{ height: "100%" }} getTooltip={tooltip}
          onClick={(info: PickingInfo<ResourceSite>) => { if (info.object && info.layer?.id === "resource-sites") setManaging(info.object.id); }}
          getCursor={({ isDragging, isHovering }) => isDragging ? "grabbing" : isHovering ? "pointer" : "default"} />
        <div role="group" aria-label="Allocation map legend" style={{
          position: "absolute", bottom: 10, left: 10, zIndex: 10, ...cardStyle, padding: "0.45rem 0.6rem", fontSize: "0.72rem", display: "grid", gap: 3,
        }}>
          {Object.values(SITE_STATUS).map(({ label, swatch }) => <span key={label} style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <span style={{ width: 10, height: 10, borderRadius: 999, background: swatch, border: "1px solid #fff" }} />{label}</span>)}
          <span style={{ display: "flex", alignItems: "center", gap: 6 }}><span style={{ width: 10, height: 10, borderRadius: 999, border: "2px solid #f97316" }} />Resources assigned</span>
          <span style={{ display: "flex", alignItems: "center", gap: 6 }}><span style={{ width: 10, height: 10, borderRadius: 999, border: "2px solid #eab308" }} />Cleared, resources still there</span>
          <span style={{ display: "flex", alignItems: "center", gap: 6 }}><span style={{ width: 10, height: 10, borderRadius: 999, border: "2px solid #3b82f6" }} />Under maintenance</span>
          <span style={{ color: "var(--text-muted)" }}>{sites.length} fiber site(s)</span>
        </div>
      </MapContainer>

      <div style={{ height: 600, display: "flex", flexDirection: "column", gap: "0.75rem", minWidth: 0 }}>
        <Panel title="Deployed Equipment" icon={Truck} count={deployed.length}>
          {deployed.length === 0 ? <Empty text="No equipment deployed" /> : deployed.map(item =>
            <PanelRow key={item.id} primary={item.name} secondary={item.location.label} badge={<Badge label={CATEGORIES[item.category] ?? item.category} color="var(--accent-blue)" />} />)}
        </Panel>
        <Panel title="Ready Equipment" icon={CheckCircle2} count={ready.length}>
          {ready.length === 0 ? <Empty text="No equipment ready" /> : ready.map(item =>
            <PanelRow key={item.id} primary={item.name} secondary={item.location.label} badge={<Badge label={CATEGORIES[item.category] ?? item.category} color="var(--accent-green)" />} />)}
        </Panel>
        <Panel title="Personnel Status" icon={Users} count={personnel.length}>
          {personnel.length === 0 ? <Empty text="No techs recorded" /> : personnel.map(tech =>
            <PanelRow key={tech.id} primary={tech.name} secondary={tech.site_name}
              badge={<Badge {...(PERSONNEL_STATUSES[tech.status] ?? { label: tech.status, color: "var(--text-muted)" })} />} />)}
        </Panel>
      </div>
    </div>

    {notice && <div role={notice.kind === "error" ? "alert" : "status"} style={{
      ...cardStyle, padding: "0.6rem 0.8rem", marginBottom: "1rem", fontSize: "0.82rem",
      borderColor: notice.kind === "error" ? "var(--accent-red)" : "var(--accent-green)",
      color: notice.kind === "error" ? "var(--accent-red)" : "var(--accent-green)",
    }}>{notice.text}</div>}

    <div>
      {canAllocate && <form ref={formRef} onSubmit={allocate} style={{ ...cardStyle, display: "grid", gap: "0.7rem" }}>
        <h3 style={{ margin: 0, fontSize: "0.95rem", display: "flex", alignItems: "center", gap: 6 }}><Send size={15} />Resource Assignment</h3>
        <Field label="Fiber site (or click it on the map)">
          <select required value={selectedSite} onChange={event => setSelectedSite(event.target.value)} style={inputStyle}>
            <option value="">Select a site…</option>
            {sites.map(site => <option key={site.id} value={site.id}>{site.name} — {SITE_STATUS[site.status].label}</option>)}
          </select>
        </Field>
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "0.7rem" }}>
          <fieldset style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}>
            <legend style={{ color: "var(--text-secondary)", fontSize: "0.76rem" }}>Techs ({techIds.length})</legend>
            {searchBox("Search techs", techSearch, setTechSearch)}
            <div style={checkList}>
              {shownTechs.length === 0 && <span style={{ color: "var(--text-muted)" }}>{onDuty.length ? "No techs match the search" : "No techs on duty"}</span>}
              {shownTechs.map(tech => <label key={tech.id} style={{ display: "flex", gap: 8, alignItems: "center", textAlign: "left", fontSize: "0.76rem", padding: "0.3rem 0.2rem", cursor: "pointer" }}>
                <input type="checkbox" className="searchable-multi-select-checkbox" checked={techIds.includes(tech.id)} onChange={() => toggle(techIds, setTechIds, tech.id)} />
                <span>{tech.name}<br /><span style={{ color: "var(--text-muted)" }}>{PERSONNEL_STATUSES[tech.status]?.label} · {tech.site_name}</span></span>
              </label>)}
            </div>
          </fieldset>
          <fieldset style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}>
            <legend style={{ color: "var(--text-secondary)", fontSize: "0.76rem" }}>Ready equipment ({equipmentIds.length})</legend>
            {searchBox("Search ready equipment", equipmentSearch, setEquipmentSearch)}
            <div style={checkList}>
              {shownEquipment.length === 0 && <span style={{ color: "var(--text-muted)" }}>{ready.length ? "No equipment matches the search" : "No equipment ready"}</span>}
              {shownEquipment.map(item => <label key={item.id} style={{ display: "flex", gap: 8, alignItems: "center", textAlign: "left", fontSize: "0.76rem", padding: "0.3rem 0.2rem", cursor: "pointer" }}>
                <input type="checkbox" className="searchable-multi-select-checkbox" checked={equipmentIds.includes(item.id)} onChange={() => toggle(equipmentIds, setEquipmentIds, item.id)} />
                <span>{item.name}<br /><span style={{ color: "var(--text-muted)" }}>{CATEGORIES[item.category]} · {item.location.label}</span></span>
              </label>)}
            </div>
          </fieldset>
        </div>
        {equipmentIds.length > 0 && <Field label="Equipment transport">
          <select value={carrier} onChange={event => setCarrier(event.target.value)} style={inputStyle}>
            <option value="">Delivered directly to the site</option>
            {personnel.filter(tech => techIds.includes(tech.id)).map(tech => <option key={tech.id} value={tech.id}>Carried by {tech.name} (follows the tech)</option>)}
          </select>
        </Field>}
        <Field label="Allocation note (saved as the equipment status description)">
          <input maxLength={4000} value={note} placeholder={target ? `Allocated to ${target.name}` : "Allocated to …"} onChange={event => setNote(event.target.value)} style={inputStyle} />
        </Field>
        <button type="submit" disabled={assign.isPending || !target || (techIds.length === 0 && equipmentIds.length === 0)} style={buttonStyle("var(--accent-green)")}>
          {assign.isPending ? <Loader2 size={14} className="spin" /> : <Send size={14} />}Allocate
        </button>
      </form>}

      <section style={{ ...cardStyle, marginTop: "1rem" }}>
        <h3 style={{ margin: "0 0 0.6rem", fontSize: "0.95rem", display: "flex", alignItems: "center", gap: 6 }}><MapPin size={15} />Active Assignments ({assignments.length} site(s))</h3>
        {assignments.length === 0 && <Empty text={`Nothing assigned; all techs and equipment are at ${home} or offsite.`} />}
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(380px, 1fr))", gap: "0.75rem", alignItems: "start" }}>
          {assignments.map(([id, { techs, items }]) => {
            const site = sites.find(entry => entry.id === id);
            const name = siteName(id);
            const cleared = site?.status === "up";
            const present = techs.filter(tech => tech.status !== "RETURNING");
            return <div key={id} style={{ background: "var(--bg-secondary)", border: `1px solid ${cleared ? "#eab308" : "var(--border-primary)"}`, borderRadius: 8, padding: "0.6rem 0.75rem" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 4 }}>
                <button type="button" onClick={() => setSelectedSite(String(id))} title="Select on the map"
                  style={{ background: "none", border: 0, padding: 0, color: "var(--text-primary)", fontWeight: 700, cursor: "pointer", fontSize: "0.85rem", textAlign: "left" }}>{name}</button>
                {cleared ? <Badge label="Cleared" color="#eab308" />
                  : site && <Badge label={SITE_STATUS[site.status].label} color={SITE_STATUS[site.status].swatch} />}
                {canAllocate && present.length > 0 && <button type="button" disabled={assign.isPending} onClick={() => clearSite(id, name, techs)}
                  title="Every tech here heads back with what they carry; equipment left at the site stays deployed until picked up"
                  style={{ marginLeft: "auto", background: "none", border: 0, padding: 0, color: "var(--accent-green)", fontSize: "0.74rem", fontWeight: 650, cursor: "pointer" }}>Clear site</button>}
              </div>
              {siteRows(id, techs, items)}
            </div>;
          })}
        </div>
      </section>
    </div>

    {managing != null && (() => {
      const site = sites.find(entry => entry.id === managing);
      if (!site) return null;
      const here = assignments.find(([id]) => id === managing)?.[1] ?? { techs: [], items: [] };
      const installed = equipment.filter(item => item.is_permanent && item.location.site_id === managing);
      const present = here.techs.filter(tech => tech.status !== "RETURNING");
      const cleared = site.status === "up" && (here.techs.length > 0 || here.items.length > 0);
      return <Dialog title={`Manage site: ${site.name}`} onClose={() => setManaging(null)}>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", fontSize: "0.8rem", marginBottom: "0.75rem" }}>
          <Badge label={SITE_STATUS[site.status].label} color={SITE_STATUS[site.status].swatch} />
          {cleared && <Badge label="Cleared" color="#eab308" />}
          {site.under_maintenance && <Badge label="Under maintenance" color="var(--accent-blue)" />}
          <span style={{ color: "var(--text-secondary)" }}>{site.alert_count} unresolved alert(s) · {site.loc_type}</span>
        </div>
        {notice && <div role={notice.kind === "error" ? "alert" : "status"} style={{ fontSize: "0.78rem", marginBottom: "0.6rem",
          color: notice.kind === "error" ? "var(--accent-red)" : "var(--accent-green)" }}>{notice.text}</div>}
        <div style={{ color: "var(--text-muted)", fontSize: "0.72rem", fontWeight: 700, letterSpacing: "0.5px", textTransform: "uppercase" }}>Resources here</div>
        {here.techs.length + here.items.length === 0
          ? <Empty text="No techs or equipment assigned to this site." />
          : siteRows(managing, here.techs, here.items)}
        {installed.length > 0 && <div style={{ color: "var(--text-secondary)", fontSize: "0.76rem", marginTop: "0.6rem" }}>
          Installed: {installed.map(item => `${item.name} (${EQUIPMENT_STATUSES[item.status]?.label ?? item.status})`).join(", ")}
        </div>}
        {canAllocate && <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: "1rem" }}>
          {present.length > 0 && <button type="button" disabled={assign.isPending} onClick={() => clearSite(managing, site.name, here.techs)}
            title="Every tech here heads back with what they carry; equipment left at the site stays deployed until picked up"
            style={buttonStyle("var(--bg-tertiary)")}><CheckCircle2 size={14} />Clear site</button>}
          <button type="button" onClick={() => {
            setSelectedSite(String(managing)); setManaging(null);
            requestAnimationFrame(() => formRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }));
          }} style={buttonStyle("var(--accent-green)")}><Send size={14} />Allocate to this site</button>
        </div>}
      </Dialog>;
    })()}
  </>;
}

/** One cell of the preparedness strip: label, big value, detail line, icon on the right. */
function Stat({ label, value, detail, icon: Icon, color, title }: {
  label: string; value: string; detail: string; icon: typeof Truck; color?: string; title?: string;
}) {
  return <div title={title} style={{ flex: "1 1 180px", padding: "0.85rem 1rem", display: "flex", justifyContent: "space-between", gap: 8, minWidth: 0 }}>
    <div style={{ minWidth: 0 }}>
      <div style={{ color: "var(--text-muted)", fontSize: "0.68rem", fontWeight: 700, letterSpacing: "0.6px", textTransform: "uppercase" }}>{label}</div>
      <div style={{ fontSize: "1.6rem", fontWeight: 700, lineHeight: 1.2, marginTop: 4, color: color ?? "var(--text-primary)" }}>{value}</div>
      <div style={{ color: "var(--text-secondary)", fontSize: "0.72rem", marginTop: 2 }}>{detail}</div>
    </div>
    <Icon size={20} aria-hidden style={{ color: "var(--text-muted)", flex: "none" }} />
  </div>;
}

/**
 * Preparedness at a glance. Readiness = (Ready movable equipment + Available techs) / (all movable equipment +
 * techs not off duty); permanently installed equipment belongs to its site and is left out.
 */
function PreparednessStrip({ sites, equipment, personnel }: { sites: ResourceSite[]; equipment: Equipment[]; personnel: Personnel[] }) {
  const movable = equipment.filter(item => !item.is_permanent);
  const onDuty = personnel.filter(tech => tech.status !== "OFF_DUTY");
  const count = <T,>(list: T[], test: (item: T) => boolean) => list.filter(test).length;
  const readyItems = count(movable, item => item.status === "READY");
  const availableTechs = count(onDuty, tech => tech.status === "AVAILABLE");
  const pool = movable.length + onDuty.length;
  const readiness = pool ? Math.round(100 * (readyItems + availableTechs) / pool) : 0;
  const generators = movable.filter(item => item.category === "MOBILE_GENERATOR");
  const deployed = movable.filter(item => item.status === "DEPLOYED");
  const covered = new Set([
    ...personnel.map(personnelSiteId), ...movable.map(equipmentSiteId),
  ].filter((id): id is number => id != null));
  const down = sites.filter(site => site.status !== "up");
  const pct = (n: number, of: number) => `${n} / ${of}`;
  return <section aria-label="Preparedness" style={{ ...cardStyle, padding: 0, display: "flex", flexWrap: "wrap", marginBottom: "1rem" }}>
    {[
      <Stat key="r" label="Readiness" value={pool ? `${readiness}%` : "—"} icon={Gauge}
        color={!pool ? undefined : readiness >= 60 ? "var(--accent-green)" : readiness >= 30 ? "var(--accent-orange)" : "var(--accent-red)"}
        detail={`${readyItems + availableTechs} of ${pool} ready or available`}
        title="Ready movable equipment plus available techs, out of all movable equipment and on-duty techs" />,
      <Stat key="g" label="Generators ready" value={pct(count(generators, g => g.status === "READY"), generators.length)} icon={Activity}
        detail={`${count(generators, g => g.status === "DEPLOYED")} deployed · ${count(generators, g => g.status === "MAINTENANCE" || g.status === "NOT_READY")} unavailable`} />,
      <Stat key="t" label="Techs available" value={pct(availableTechs, onDuty.length)} icon={HardHat}
        detail={`${count(onDuty, t => t.status === "EN_ROUTE")} en route · ${count(onDuty, t => t.status === "ON_SITE")} on site · ${count(onDuty, t => t.status === "RETURNING")} returning`} />,
      <Stat key="d" label="Fiber sites down" value={pct(down.length, sites.length)} icon={AlertTriangle}
        color={down.length ? "var(--accent-red)" : undefined}
        detail={`${count(down, site => !covered.has(site.id))} with no resources assigned`} />,
      <Stat key="e" label="Equipment deployed" value={String(deployed.length)} icon={Truck}
        detail={`across ${new Set(deployed.map(equipmentSiteId).filter(id => id != null)).size} site(s)`} />,
    ].map((cell, index) => <div key={index} style={{ display: "contents" }}>
      {index > 0 && <div aria-hidden style={{ width: 1, background: "var(--border-primary)" }} />}
      {cell}
    </div>)}
  </section>;
}

/** Resource Allocation: the Allocation Board and the Resource Management records tab. */
export function ResourcesPage() {
  const [tab, setTab] = useState<"allocation" | "manage">("allocation");
  const homeQuery = useQuery({ queryKey: ["resources-home-base"], queryFn: () => api.get<HomeBase>("/resources/home-base").then(r => r.data) });
  const home = homeQuery.data?.name ?? "LR Campus";
  // Shared with the Resource Management tab (same query keys); polled so the board follows other users.
  const sitesQuery = useQuery({ queryKey: ["resources-sites"], queryFn: () => api.get<ResourceSite[]>("/resources/sites").then(r => r.data), refetchInterval: POLL_MS });
  const equipmentQuery = useQuery({ queryKey: ["resources-equipment"], queryFn: () => api.get<Equipment[]>("/resources/equipment").then(r => r.data), refetchInterval: POLL_MS });
  const personnelQuery = useQuery({ queryKey: ["resources-personnel"], queryFn: () => api.get<Personnel[]>("/resources/personnel").then(r => r.data), refetchInterval: POLL_MS });
  const failed = [sitesQuery, equipmentQuery, personnelQuery].find(query => query.isError);

  const tabButton = (key: typeof tab, text: string, Icon: typeof Truck) =>
    <button type="button" role="tab" aria-selected={tab === key} onClick={() => setTab(key)} style={{
      ...buttonStyle(tab === key ? "var(--accent-blue)" : "var(--bg-card)"), color: tab === key ? "#fff" : "var(--text-secondary)",
    }}><Icon size={15} />{text}</button>;

  return <main style={{ padding: "1.4rem", maxWidth: 1600, margin: "0 auto", color: "var(--text-primary)" }}>
    <header style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", gap: "1rem", flexWrap: "wrap", marginBottom: "1rem" }}>
      <div>
        <h1 style={{ display: "flex", alignItems: "center", gap: 8, margin: 0, fontSize: "1.35rem" }}><Boxes size={22} />Resource Allocation</h1>
        <p style={{ margin: "0.35rem 0 0", color: "var(--text-muted)", fontSize: "0.8rem" }}>
          Allocate generators, replacement equipment, and field technicians to fiber sites.
        </p>
      </div>
      <div style={{ ...cardStyle, padding: "0.6rem 0.8rem", fontSize: "0.8rem", display: "flex", alignItems: "center", gap: 8 }}>
        <Home size={15} aria-hidden /><strong>Home base:</strong><span>{home}</span>      </div>
    </header>
    <PreparednessStrip sites={sitesQuery.data ?? []} equipment={equipmentQuery.data ?? []} personnel={personnelQuery.data ?? []} />
    <nav role="tablist" aria-label="Resource Allocation views" style={{ display: "flex", gap: 8, marginBottom: "1rem" }}>
      {tabButton("allocation", "Allocation Board", MapPin)}
      {tabButton("manage", "Resource Management", Boxes)}
    </nav>
    {failed && <div role="alert" style={{ ...cardStyle, marginBottom: "1rem", color: "var(--accent-red)", fontSize: "0.82rem" }}>
      {getApiErrorMessage(failed.error, "Resource data could not be loaded.")}
      <button type="button" onClick={() => failed.refetch()} style={{ ...buttonStyle(), marginLeft: "0.75rem" }}><RefreshCw size={14} /> Retry</button>
    </div>}
    {tab === "allocation"
      ? <AllocationBoard sites={sitesQuery.data ?? []} home={home} equipment={equipmentQuery.data ?? []} personnel={personnelQuery.data ?? []} />
      : <ManagementTab sites={sitesQuery.data ?? []} home={home} />}
  </main>;
}
