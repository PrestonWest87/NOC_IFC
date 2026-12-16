import { useId, useState, type FormEvent } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Save } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { Notice } from "../../components/ui/Badge";
import { Dialog } from "../../components/ui/Dialog";
import { Checkbox, Field, Input, Select, Textarea } from "../../components/ui/Form";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";
import {
  EQUIPMENT_KEY, EQUIPMENT_STATUSES, PERSONNEL_KEY, PERSONNEL_STATUSES, SITES_KEY, locationKinds, statusAllowed, useResourceRules,
  type Equipment, type EquipmentCategory, type Personnel, type ResourceSite,
} from "./resources";

/** Create (no id) or update a record, refresh the given lists, toast, and close. */
function useSave(path: string, noun: string, queryKeys: string[][], onDone: () => void) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ id, body }: { id?: number; body: object }) => id ? api.put(`${path}/${id}`, body) : api.post(path, body),
    onSuccess: (_response, { id }) => {
      queryKeys.forEach(queryKey => queryClient.invalidateQueries({ queryKey }));
      toast({ tone: "success", title: id ? `${noun} saved` : `${noun} added` });
      onDone();
    },
  });
}

type Errors = Partial<Record<string, string>>;

/**
 * Field errors to show: the form's own checks once a save was attempted, plus a server rejection that names one of
 * `fields` ("Contact phone must…", "status_description is required.") on that field. Anything else goes in `general`.
 */
function useFieldErrors(local: Errors, saveError: unknown, fallback: string, fields: string[]) {
  const [attempted, setAttempted] = useState(false);
  const server = saveError ? getApiErrorMessage(saveError, fallback) : "";
  const serverField = server ? fields.find(field => new RegExp(`\\b${field}\\b`, "i").test(server)) : undefined;
  const errors: Errors = attempted ? { ...local } : {};
  if (serverField && !errors[serverField]) errors[serverField] = server;
  return { errors, general: serverField ? "" : server, attempt: () => { setAttempted(true); return Object.keys(local).length === 0; } };
}

function SitePicker({ sites, value, onChange, error }: { sites: ResourceSite[]; value: string; onChange: (value: string) => void; error?: string }) {
  return (
    <Field label="Site" required error={error}>
      <Select value={value} onChange={event => onChange(event.target.value)}>
        <option value="">Select a site…</option>
        {sites.map(site => <option key={site.id} value={site.id}>{site.name}</option>)}
      </Select>
    </Field>
  );
}

function SaveFooter({ formId, pending, onClose }: { formId: string; pending: boolean; onClose: () => void }) {
  return (
    <>
      <Button onClick={onClose}>Cancel</Button>
      <Button type="submit" form={formId} variant="primary" icon={Save} loading={pending}>Save</Button>
    </>
  );
}

export function EquipmentDialog({ item, categories, sites, techs, home, onClose }: {
  item: Equipment | null; categories: EquipmentCategory[]; sites: ResourceSite[]; techs: Personnel[]; home: string; onClose: () => void;
}) {
  const formId = useId();
  const kinds = locationKinds(home);
  const [form, setForm] = useState({
    name: item?.name ?? "", category: item?.category ?? categories[0]?.key ?? "", status: item?.status ?? "READY",
    status_description: item?.status_description ?? "", location_kind: item?.location.kind ?? "CAMPUS",
    site_id: item?.location.kind === "SITE" ? String(item.location.site_id ?? "") : "",
    tech_id: item?.location.tech_id ? String(item.location.tech_id) : "",
    offsite_custodian: item?.location.offsite_custodian ?? "",
  });
  const [permanent, setPermanent] = useState(item?.is_permanent ?? false);
  const save = useSave("/resources/equipment", "Equipment", [EQUIPMENT_KEY, SITES_KEY], onClose);
  const set = (key: keyof typeof form) => (value: string) => setForm(current => ({ ...current, [key]: value }));
  const isPermanent = permanent && form.location_kind === "SITE";
  // The server's rules; until they load nothing is flagged and the server still validates the save.
  const rules = useResourceRules();
  const allowedKinds = rules?.status_locations[form.status] ?? [];
  const installable = !!rules?.install_statuses.includes(form.status) && !allowedKinds.includes("SITE");
  const locationError = !rules || statusAllowed(rules, form.status, form.location_kind, isPermanent) ? "" :
    isPermanent && !rules.install_statuses.includes(form.status) ? `A permanent install cannot be ${EQUIPMENT_STATUSES[form.status].label.toLowerCase()}.` :
    `${EQUIPMENT_STATUSES[form.status].label} equipment must be ${allowedKinds.map(kind => kinds[kind].toLowerCase()).join(" or ")}`
    + (installable ? ", or permanently installed at its site." : ".");

  const local: Errors = {};
  if (!form.name.trim()) local.name = "Enter a name.";
  if (form.status !== "READY" && !form.status_description.trim()) local.status_description = "Say why the equipment has this status.";
  if (form.location_kind === "SITE" && !form.site_id) local.site_id = "Select a site.";
  if (form.location_kind === "TECH" && !form.tech_id) local.tech_id = "Select a tech.";
  if (form.location_kind === "OFFSITE" && !form.offsite_custodian.trim()) local.offsite_custodian = "Enter who holds it.";
  const { errors, general, attempt } = useFieldErrors(local, save.error, "Equipment could not be saved.",
    ["name", "status_description", "site_id", "tech_id", "offsite_custodian"]);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!attempt() || locationError) return;
    save.mutate({ id: item?.id, body: {
      name: form.name, category: form.category, status: form.status, status_description: form.status_description,
      location_kind: form.location_kind,
      site_id: form.location_kind === "SITE" ? Number(form.site_id) : null,
      tech_id: form.location_kind === "TECH" ? Number(form.tech_id) : null,
      offsite_custodian: form.location_kind === "OFFSITE" ? form.offsite_custodian : null,
      is_permanent: isPermanent,
    } });
  };

  return (
    <Dialog open onClose={onClose} title={item ? `Edit ${item.name}` : "Add equipment"} footer={<SaveFooter formId={formId} pending={save.isPending} onClose={onClose} />}>
      <form id={formId} onSubmit={submit} noValidate className="grid gap-3">
        <Field label="Name" required error={errors.name}><Input maxLength={128} value={form.name} onChange={event => set("name")(event.target.value)} /></Field>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Category">
            <Select value={form.category} onChange={event => set("category")(event.target.value)}>
              {categories.map(({ key, label }) => <option key={key} value={key}>{label}</option>)}
            </Select>
          </Field>
          <Field label="Status">
            <Select value={form.status} onChange={event => set("status")(event.target.value)}>
              {Object.entries(EQUIPMENT_STATUSES).map(([key, { label }]) => <option key={key} value={key}>{label}</option>)}
            </Select>
          </Field>
        </div>
        <Field label="Status description" hint={form.status === "READY" ? "Optional for Ready equipment." : "The reason for the status."}
          required={form.status !== "READY"} error={errors.status_description}>
          <Textarea maxLength={4000} rows={3} value={form.status_description} onChange={event => set("status_description")(event.target.value)} />
        </Field>
        <Field label="Location" error={locationError || undefined}>
          <Select value={form.location_kind} onChange={event => set("location_kind")(event.target.value)}>
            {Object.entries(kinds).map(([key, text]) => <option key={key} value={key}>{text}</option>)}
          </Select>
        </Field>
        {form.location_kind === "SITE" && (
          <>
            <SitePicker sites={sites} value={form.site_id} onChange={set("site_id")} error={errors.site_id} />
            <Checkbox label="Permanently installed at this site" checked={permanent} onChange={checked => setPermanent(checked)} />
          </>
        )}
        {form.location_kind === "TECH" && (
          <Field label="Tech" hint="The equipment follows the tech's site." required error={errors.tech_id}>
            <Select value={form.tech_id} onChange={event => set("tech_id")(event.target.value)}>
              <option value="">Select a tech…</option>
              {techs.map(tech => <option key={tech.id} value={tech.id}>{tech.name} — {tech.site_name}</option>)}
            </Select>
          </Field>
        )}
        {form.location_kind === "OFFSITE" && (
          <Field label="Custodian" hint="Who controls it, such as a vendor or owner." required error={errors.offsite_custodian}>
            <Input maxLength={255} value={form.offsite_custodian} onChange={event => set("offsite_custodian")(event.target.value)} />
          </Field>
        )}
        {general && <Notice tone="danger">{general}</Notice>}
      </form>
    </Dialog>
  );
}

export function PersonnelDialog({ item, sites, home, onClose }: {
  item: Personnel | null; sites: ResourceSite[]; home: string; onClose: () => void;
}) {
  const formId = useId();
  const [form, setForm] = useState({
    name: item?.name ?? "", email: item?.email ?? "", phone: item?.phone ?? "", status: item?.status ?? "AVAILABLE",
    site_kind: item?.site_kind ?? "CAMPUS", site_id: item?.site_kind === "SITE" && item.site_id ? String(item.site_id) : "",
  });
  // Equipment and site status depend on a tech's current site.
  const save = useSave("/resources/personnel", "Tech", [PERSONNEL_KEY, EQUIPMENT_KEY, SITES_KEY], onClose);
  const set = (key: keyof typeof form) => (value: string) => setForm(current => ({ ...current, [key]: value }));

  const local: Errors = {};
  if (!form.name.trim()) local.name = "Enter a name.";
  if (!form.email.trim() && !form.phone.trim()) local.email = local.phone = "Enter an email or a phone number.";
  else if (form.email.trim() && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(form.email.trim())) local.email = "Enter a valid email address.";
  if (form.site_kind === "SITE" && !form.site_id) local.site_id = "Select a site.";
  const { errors, general, attempt } = useFieldErrors(local, save.error, "Tech could not be saved.", ["name", "email", "phone", "site_id"]);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!attempt()) return;
    save.mutate({ id: item?.id, body: { ...form, email: form.email || null, phone: form.phone || null, site_id: form.site_kind === "SITE" ? Number(form.site_id) : null } });
  };

  return (
    <Dialog open onClose={onClose} title={item ? `Edit ${item.name}` : "Add tech"} footer={<SaveFooter formId={formId} pending={save.isPending} onClose={onClose} />}>
      <form id={formId} onSubmit={submit} noValidate className="grid gap-3">
        <Field label="Name" required error={errors.name}><Input maxLength={128} value={form.name} onChange={event => set("name")(event.target.value)} /></Field>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Email" hint="Email or phone is required." error={errors.email}><Input type="email" maxLength={254} autoComplete="off" value={form.email} onChange={event => set("email")(event.target.value)} /></Field>
          <Field label="Phone" hint="Digits, +, separators, optional ext." error={errors.phone}><Input type="tel" maxLength={64} autoComplete="off" value={form.phone} onChange={event => set("phone")(event.target.value)} /></Field>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Status">
            <Select value={form.status} onChange={event => set("status")(event.target.value)}>
              {Object.entries(PERSONNEL_STATUSES).map(([key, { label }]) => <option key={key} value={key}>{label}</option>)}
            </Select>
          </Field>
          <Field label="Working at, or heading to/from">
            <Select value={form.site_kind} onChange={event => set("site_kind")(event.target.value)}>
              <option value="CAMPUS">Home base ({home})</option>
              <option value="SITE">Monitored site</option>
            </Select>
          </Field>
        </div>
        {form.site_kind === "SITE" && <SitePicker sites={sites} value={form.site_id} onChange={set("site_id")} error={errors.site_id} />}
        {general && <Notice tone="danger">{general}</Notice>}
      </form>
    </Dialog>
  );
}
