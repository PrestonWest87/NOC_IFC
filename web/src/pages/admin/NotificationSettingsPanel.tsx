import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BellRing, RotateCcw, Save } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { ConfirmButton } from "../../components/ui/ConfirmButton";
import { Field, Input, Textarea } from "../../components/ui/Form";
import { Badge, Notice } from "../../components/ui/Badge";
import { Skeleton } from "../../components/ui/Data";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";

/** Overridable fields; anything not saved falls back to its environment variable. */
const FIELDS = [
  "risk_alert_recipients", "remedyforce_ticket_email", "noc_notify_email", "noc_onpage_email", "itnetwork_onpage_email",
  "crime_alert_sms", "crime_alert_email", "sap_status_feed_url",
] as const;
type FieldKey = typeof FIELDS[number];
type Settings = Partial<Record<FieldKey, string | number | boolean | null>> & {
  sources?: Record<string, string>;
};

const RECIPIENT_FIELDS: { key: FieldKey; label: string; placeholder: string }[] = [
  { key: "remedyforce_ticket_email", label: "Remedyforce ticket destination", placeholder: "remedyforce@example.com" },
  { key: "noc_notify_email", label: "NOC notification destination", placeholder: "noc@example.com" },
  { key: "noc_onpage_email", label: "NOC on-page destination", placeholder: "noc-onpage@example.com" },
  { key: "itnetwork_onpage_email", label: "IT/network on-page destination", placeholder: "itnetwork-onpage@example.com" },
  { key: "crime_alert_sms", label: "Crime alert SMS gateway email", placeholder: "5551234567@carrier.example" },
  { key: "crime_alert_email", label: "Crime alert email fallback", placeholder: "security@example.com" },
];

/** Alert routing destinations and cloud status settings. */
export function NotificationSettingsPanel() {
  const query = useQuery({
    queryKey: ["integration-settings"],
    queryFn: () => api.get<Settings>("/application-settings/integrations").then(response => response.data),
  });

  return (
    <Panel title={<span className="inline-flex items-center gap-2"><BellRing className="size-4 text-fg-muted" aria-hidden />Notification destinations and cloud status</span>}
      description="Saved values apply to the API and worker without a restart. Blank destinations disable them; resetting restores the environment values.">
      {query.isLoading ? <Skeleton className="h-64" /> : query.isError ? <Notice tone="danger">{getApiErrorMessage(query.error, "Notification and integration settings could not be loaded.")}</Notice>
        : query.data && <SettingsForm key={query.dataUpdatedAt} initial={query.data} />}
    </Panel>
  );
}

function SettingsForm({ initial }: { initial: Settings }) {
  const queryClient = useQueryClient();
  const [form, setForm] = useState(initial);
  const [dirty, setDirty] = useState<Set<FieldKey>>(new Set());

  const save = useMutation({
    mutationFn: (data: Record<string, unknown>) => api.put("/application-settings/integrations", data),
    onSuccess: () => {
      toast({ tone: "success", title: "Notification and integration settings saved" });
      queryClient.invalidateQueries({ queryKey: ["integration-settings"] });
    },
    onError: error => toast({ tone: "danger", title: "Settings not saved", message: getApiErrorMessage(error) }),
  });

  const update = (field: FieldKey, value: string | number | boolean) => {
    setForm(previous => ({ ...previous, [field]: value }));
    setDirty(previous => new Set(previous).add(field));
  };
  // Send only edited fields so untouched values keep following the environment.
  const saveChanges = () => {
    const data: Record<string, unknown> = Object.fromEntries([...dirty].map(field => [field, form[field]]));
    if (!Object.keys(data).length) {
      toast({ tone: "info", title: "No changes to save" });
      return;
    }
    save.mutate(data);
  };
  const source = (field: string) => <Badge tone={form.sources?.[field] === "database" ? "accent" : "neutral"}>{form.sources?.[field] || "environment"}</Badge>;
  const text = (field: FieldKey) => String(form[field] ?? "");

  return (
    <div className="grid gap-5">
      <Field label={<span className="inline-flex items-center gap-2">Risk alert and daily brief recipients {source("risk_alert_recipients")}</span>} hint="Comma-separated.">
        <Textarea className="min-h-16" value={text("risk_alert_recipients")} onChange={e => update("risk_alert_recipients", e.target.value)} placeholder="noc@example.com, security@example.com" />
      </Field>
      <div className="grid gap-4 md:grid-cols-2 2xl:grid-cols-3">
        {RECIPIENT_FIELDS.map(field => (
          <Field key={field.key} label={<span className="inline-flex items-center gap-2">{field.label} {source(field.key)}</span>}>
            <Input value={text(field.key)} onChange={e => update(field.key, e.target.value)} placeholder={field.placeholder} />
          </Field>
        ))}
      </div>

      <div className="grid gap-4 border-t border-line pt-4">
        <h3 className="text-xs font-semibold tracking-[.1em] text-fg-muted uppercase">Cloud status</h3>
        <Field label={<span className="inline-flex items-center gap-2">SAP tenant status feed URL {source("sap_status_feed_url")}</span>}
          hint="RSS or Atom feed for your SAP tenant, polled with the other Cloud services providers. SAP has no public feed; blank shows SAP as not configured.">
          <Input type="url" value={text("sap_status_feed_url")} onChange={e => update("sap_status_feed_url", e.target.value)} placeholder="https://tenant.example.com/status/rss" />
        </Field>
      </div>

      <div className="flex flex-wrap gap-2 border-t border-line pt-4">
        <Button size="sm" variant="primary" icon={Save} loading={save.isPending} onClick={saveChanges}>Save destinations and cloud status</Button>
        <ConfirmButton size="sm" variant="secondary" icon={RotateCcw} disabled={save.isPending} confirmTitle="Reset to environment values?"
          confirmDescription="All saved destination and cloud status overrides are removed. The environment values apply again."
          confirmLabel="Reset" onConfirm={() => save.mutate(Object.fromEntries(FIELDS.map(field => [field, null])))}>Reset to environment</ConfirmButton>
      </div>
    </div>
  );
}
