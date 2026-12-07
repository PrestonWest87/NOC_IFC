import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Save } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Field, Input, Textarea } from "../../components/ui/Form";
import { SectionHeader } from "../../components/ui/SectionNav";
import api, { getApiErrorMessage } from "../../utils/api";
import { cx } from "../../utils/cx";
import { toast } from "../../utils/toast";
import { TEMPLATES_KEY, useTemplates, type EmailTemplate } from "./email";

type Draft = Pick<EmailTemplate, "default_subject" | "default_body" | "default_to" | "default_cc" | "default_bcc">;

/** Administrator editor for each template's shared default recipients, subject, and message. */
export function TemplatesTab() {
  const catalog = useTemplates();
  const templates = catalog.data?.templates ?? [];
  const [selectedKey, setSelectedKey] = useState("");
  const template = templates.find(item => item.key === selectedKey) ?? templates[0];
  if (!template) return null;

  return (
    <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 lg:grid-cols-[260px_minmax(0,1fr)]">
      <Panel flush title="Templates" description="Defaults for new messages; senders can still edit each email.">
        <nav aria-label="Templates" className="max-h-[70vh] overflow-y-auto py-1">
          {templates.map(item => (
            <button key={item.key} type="button" aria-current={item.key === template.key || undefined} onClick={() => setSelectedKey(item.key)}
              className={cx("block w-full border-l-2 px-5 py-2 text-left text-xs transition-colors",
                item.key === template.key ? "border-accent-cyan bg-surface-raised/60 font-semibold text-fg" : "border-transparent text-fg-secondary hover:bg-surface-raised/40 hover:text-fg")}>
              {item.label}
            </button>
          ))}
        </nav>
      </Panel>
      <TemplateEditor key={template.key} template={template} />
    </div>
  );
}

function TemplateEditor({ template }: { template: EmailTemplate }) {
  const queryClient = useQueryClient();
  const [draft, setDraft] = useState<Draft>({
    default_subject: template.default_subject, default_body: template.default_body,
    default_to: template.default_to, default_cc: template.default_cc, default_bcc: template.default_bcc,
  });
  const set = (key: keyof Draft) => (event: { target: { value: string } }) => setDraft(current => ({ ...current, [key]: event.target.value }));

  // Routing-managed recipients are not editable defaults: Fiber To is Global From or company contacts, ONPAGE To/Cc come from the directory.
  const routing = template.routing;
  const fiberMaintenance = routing === "company_contacts";
  const fiberOnpage = routing === "onpage_directory";
  const toIsGlobalSender = routing === "fiber_outage" || routing === "fiber_follow_up";
  const editableTo = !toIsGlobalSender && !fiberOnpage && !fiberMaintenance;

  const save = useMutation({
    mutationFn: () => {
      const defaults: Partial<Draft> = { ...draft };
      if (!editableTo) delete defaults.default_to;
      if (fiberOnpage) delete defaults.default_cc;
      if (!template.allows_bcc) delete defaults.default_bcc;
      if (!template.allows_cc) defaults.default_cc = "";
      return api.put(`/operational-email/templates/${template.key}`, defaults);
    },
    onSuccess: () => {
      toast({ tone: "success", title: "Template defaults saved", message: "New drafts of this template use them." });
      queryClient.invalidateQueries({ queryKey: TEMPLATES_KEY });
    },
    onError: error => toast({ tone: "danger", title: "Defaults not saved", message: getApiErrorMessage(error, "Template defaults could not be saved.") }),
  });

  const placeholders = [
    ...template.fields.filter(field => field.visible !== false).map(field => `{{${field.key}}}`),
    ...(template.fields.some(field => field.key === "timezone") ? ["{{timezone}} (automatic)"] : []),
  ];

  return (
    <Panel>
      <div className="grid gap-4">
        <SectionHeader title={template.label} description={template.description} />
        <div className="grid gap-3 sm:grid-cols-2">
          {editableTo
            ? <Field label="Default To"><Input value={draft.default_to} onChange={set("default_to")} /></Field>
            : (
              <p className="self-end text-[11px] leading-5 text-fg-muted">
                {fiberMaintenance ? "To is each circuit company's Fiber contacts; Global From is always on Cc."
                  : fiberOnpage ? "To is chosen from ONPAGE contacts; Cc is Global From." : "To is the Global From address."}
              </p>
            )}
          {template.allows_cc && !fiberOnpage && (
            <Field label="Default Cc" hint={fiberMaintenance ? "Global From is always included." : undefined}><Input value={draft.default_cc} onChange={set("default_cc")} /></Field>
          )}
          {template.allows_bcc && <Field label="Default Bcc" className="sm:col-span-2"><Input value={draft.default_bcc} onChange={set("default_bcc")} /></Field>}
        </div>
        <Field label="Subject" hint="Placeholders use {{field_name}}.">
          <Input value={draft.default_subject} maxLength={500} onChange={set("default_subject")} />
        </Field>
        <Field label="Message" hint={placeholders.length ? `Fields: ${placeholders.join(", ")}` : undefined}>
          <Textarea value={draft.default_body} maxLength={200000} rows={16} onChange={set("default_body")} className="font-mono leading-5" />
        </Field>
        <div className="flex justify-end">
          <Button variant="primary" icon={Save} loading={save.isPending} onClick={() => save.mutate()}>Save defaults</Button>
        </div>
      </div>
    </Panel>
  );
}
