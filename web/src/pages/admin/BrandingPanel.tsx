import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Image, RotateCcw, Save } from "lucide-react";
import { BrandMark } from "../../components/BrandMark";
import { Button } from "../../components/ui/Button";
import { Field, Input, Select, Textarea } from "../../components/ui/Form";
import { Notice } from "../../components/ui/Badge";
import { Skeleton } from "../../components/ui/Data";
import { Panel } from "../../components/ui/PageShell";
import api, { getApiErrorMessage } from "../../utils/api";
import {
  BRANDING_DEPARTMENTS,
  BRANDING_ICON_OPTIONS,
  BRANDING_MODULES,
  BRANDING_QUERY_KEY,
  DEFAULT_BRANDING,
  useBranding,
  type BrandingSettings,
  type BrandIconKey,
  type BrandingDepartmentKey,
  type BrandingModuleKey,
} from "../../utils/branding";
import { toast } from "../../utils/toast";

const failed = (error: unknown) => toast({
  tone: "danger",
  title: "Branding not saved",
  message: getApiErrorMessage(error, "Branding settings could not be saved."),
});

export function BrandingPanel() {
  const query = useBranding();
  return (
    <Panel title={<span className="inline-flex items-center gap-2"><Image className="size-4 text-fg-muted" aria-hidden />Branding</span>}
      description="Names, icon choices, and brand colors for the application shell and printable reports. Status colors and appearance themes are not changed.">
      {query.isLoading ? <Skeleton className="h-72" />
        : query.isError ? <Notice tone="danger">{getApiErrorMessage(query.error, "Branding settings could not be loaded.")}</Notice>
          : <BrandingForm key={query.dataUpdatedAt} initial={query.data ?? DEFAULT_BRANDING} />}
    </Panel>
  );
}

function BrandingForm({ initial }: { initial: BrandingSettings }) {
  const [form, setForm] = useState(initial);
  const queryClient = useQueryClient();
  const save = useMutation({
    mutationFn: () => api.put("/system/branding", form),
    onSuccess: async () => {
      queryClient.setQueryData(BRANDING_QUERY_KEY, form);
      await queryClient.invalidateQueries({ queryKey: BRANDING_QUERY_KEY });
      toast({ tone: "success", title: "Branding settings saved" });
    },
    onError: failed,
  });

  const update = <K extends keyof BrandingSettings>(key: K, value: BrandingSettings[K]) =>
    setForm(previous => ({ ...previous, [key]: value }));
  const updateDepartment = (key: BrandingDepartmentKey, value: string) =>
    setForm(previous => ({ ...previous, department_names: { ...previous.department_names, [key]: value } }));
  const updateModuleLabel = (key: BrandingModuleKey, value: string) =>
    setForm(previous => ({ ...previous, module_labels: { ...previous.module_labels, [key]: value } }));
  const updateModuleIcon = (key: BrandingModuleKey, value: BrandIconKey) =>
    setForm(previous => ({ ...previous, module_icons: { ...previous.module_icons, [key]: value } }));

  const loadLogo = (file?: File) => {
    if (!file) return;
    if (!["image/png", "image/jpeg", "image/webp"].includes(file.type)) {
      toast({ tone: "danger", title: "Unsupported logo format", message: "Choose a PNG, JPEG, or WebP image." });
      return;
    }
    if (file.size > 512 * 1024) {
      toast({ tone: "danger", title: "Logo is too large", message: "The image must be 512 KiB or smaller." });
      return;
    }
    const reader = new FileReader();
    reader.onload = () => update("logo_data_url", typeof reader.result === "string" ? reader.result : "");
    reader.onerror = () => toast({ tone: "danger", title: "Logo could not be read" });
    reader.readAsDataURL(file);
  };

  return (
    <div className="grid gap-5">
      <section className="grid gap-4 md:grid-cols-2">
        <Field label="Organization name" hint="Shown beside the application mark and on report covers.">
          <Input value={form.organization_name} onChange={event => update("organization_name", event.target.value)} maxLength={120} />
        </Field>
        <Field label="Application name" hint="Short name used in the navigation header and document titles.">
          <Input value={form.application_name} onChange={event => update("application_name", event.target.value)} maxLength={60} />
        </Field>
      </section>

      <section className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(280px,.7fr)]">
        <div className="grid gap-4">
          <Field label="Application icon">
            <IconSelect value={form.app_icon} onChange={value => update("app_icon", value)} />
          </Field>
          <Field label="Organization logo" hint="PNG, JPEG, or WebP; maximum 512 KiB. Stored with the application database and included in backups.">
            <Input type="file" accept="image/png,image/jpeg,image/webp" onChange={event => loadLogo(event.target.files?.[0])} />
          </Field>
          {form.logo_data_url && (
            <div className="flex items-center gap-3">
              <img src={form.logo_data_url} alt="Current organization logo preview" className="max-h-14 max-w-48 border border-line bg-white p-2 object-contain" />
              <Button size="sm" variant="ghost" onClick={() => update("logo_data_url", "")}>Remove logo</Button>
            </div>
          )}
        </div>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-1">
          <ColorField label="Primary brand color" value={form.primary_color} onChange={value => update("primary_color", value)} />
          <ColorField label="Accent brand color" value={form.accent_color} onChange={value => update("accent_color", value)} />
        </div>
      </section>

      <section className="grid gap-3">
        <div>
          <h3 className="text-sm font-semibold text-fg">Department names</h3>
          <p className="mt-1 text-xs text-fg-muted">These names label the main navigation groups and are available as report departments.</p>
        </div>
        <div className="grid gap-3 md:grid-cols-3">
          {BRANDING_DEPARTMENTS.map(item => (
            <Field key={item.key} label={item.label}>
              <Input value={form.department_names[item.key]} onChange={event => updateDepartment(item.key, event.target.value)} maxLength={80} />
            </Field>
          ))}
        </div>
      </section>

      <section className="grid gap-3">
        <div>
          <h3 className="text-sm font-semibold text-fg">Navigation labels and icons</h3>
          <p className="mt-1 text-xs text-fg-muted">Module names and icon choices update the navigation rail, quick-open menu, and page header.</p>
        </div>
        <div className="grid gap-3">
          {BRANDING_MODULES.map(module => (
            <div key={module.key} className="grid gap-2 rounded-md border border-line p-3 md:grid-cols-[minmax(0,1fr)_minmax(180px,.45fr)]">
              <Field label={module.label}>
                <Input value={form.module_labels[module.key]} onChange={event => updateModuleLabel(module.key, event.target.value)} maxLength={80} />
              </Field>
              <Field label={`${module.label} icon`}>
                <IconSelect value={form.module_icons[module.key]} onChange={value => updateModuleIcon(module.key, value)} />
              </Field>
            </div>
          ))}
        </div>
      </section>

      <section className="grid gap-4 md:grid-cols-2">
        <Field label="PDF classification label" hint="Optional label shown in the report masthead.">
          <Input value={form.pdf_classification_label} onChange={event => update("pdf_classification_label", event.target.value)} maxLength={64} />
        </Field>
        <Field label="PDF footer" hint="Optional footer line on exported reports.">
          <Textarea value={form.pdf_footer} onChange={event => update("pdf_footer", event.target.value)} rows={2} maxLength={500} />
        </Field>
      </section>

      <div className="rounded-md border border-line p-4" style={{ borderColor: `${form.accent_color}80` }}>
        <div className="flex items-center gap-3">
          <span className="grid size-10 shrink-0 place-items-center rounded-md text-white" style={{ backgroundColor: form.primary_color }}>
            <BrandMark branding={form} className={form.logo_data_url ? "max-h-8 max-w-8 object-contain" : "size-5"} />
          </span>
          <div className="min-w-0">
            <strong className="block truncate text-sm text-fg">{form.organization_name || DEFAULT_BRANDING.organization_name}</strong>
            <span className="text-xs text-fg-muted">{form.application_name || DEFAULT_BRANDING.application_name}</span>
          </div>
          <span className="ml-auto rounded-sm px-2 py-1 text-xs font-semibold text-white" style={{ backgroundColor: form.accent_color }}>Brand preview</span>
        </div>
      </div>

      <div className="flex flex-wrap gap-2">
        <Button variant="primary" icon={Save} loading={save.isPending} onClick={() => save.mutate()}>Save branding</Button>
        <Button variant="ghost" icon={RotateCcw} onClick={() => setForm(DEFAULT_BRANDING)}>Reset to defaults</Button>
      </div>
    </div>
  );
}

function IconSelect({ value, onChange }: { value: BrandIconKey; onChange: (value: BrandIconKey) => void }) {
  return (
    <Select value={value} onChange={event => onChange(event.target.value as BrandIconKey)}>
      {BRANDING_ICON_OPTIONS.map(option => <option key={option.key} value={option.key}>{option.label}</option>)}
    </Select>
  );
}

function ColorField({ label, value, onChange }: { label: string; value: string; onChange: (value: string) => void }) {
  return (
    <Field label={label} hint="Brand surfaces only; does not change theme or risk/status colors.">
      <div className="flex items-center gap-2">
        <Input type="color" value={/^#[0-9a-f]{6}$/i.test(value) ? value : "#102A43"} onChange={event => onChange(event.target.value)} className="h-10 w-14 p-1" aria-label={`${label} picker`} />
        <Input value={value} onChange={event => onChange(event.target.value)} maxLength={7} placeholder="#102A43" />
      </div>
    </Field>
  );
}
