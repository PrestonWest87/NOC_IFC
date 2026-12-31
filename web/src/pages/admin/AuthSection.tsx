import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Eye, EyeOff, KeyRound, RotateCcw, Save } from "lucide-react";
import { SectionHeader } from "../../components/ui/SectionNav";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Checkbox, Field, Input } from "../../components/ui/Form";
import { Notice, StatusDot } from "../../components/ui/Badge";
import { Skeleton } from "../../components/ui/Data";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";

type AuthSettings = {
  enabled: boolean;
  tenant_id: string;
  client_id: string;
  callback_uri: string;
  client_secret_configured: boolean;
  source: "environment" | "database";
  restart_required: boolean;
};

type AuthForm = {
  enabled: boolean;
  tenant_id: string;
  client_id: string;
  callback_uri: string;
  client_secret: string;
  clear_client_secret: boolean;
};

const QUERY_KEY = ["microsoft-entra-admin-settings"];

const formFromSettings = (settings: AuthSettings): AuthForm => ({
  enabled: settings.enabled,
  tenant_id: settings.tenant_id,
  client_id: settings.client_id,
  callback_uri: settings.callback_uri,
  client_secret: "",
  clear_client_secret: false,
});

/** Microsoft Entra sign-in configuration. Only the server can apply changes after an API restart. */
export function AuthSection({ canManage }: { canManage: boolean }) {
  const settingsQuery = useQuery({
    queryKey: QUERY_KEY,
    queryFn: () => api.get<AuthSettings>("/settings/auth/microsoft").then(response => response.data),
  });

  return (
    <div className="grid gap-5">
      <SectionHeader
        title="Authentication"
        description="Configure the single-tenant Microsoft Entra sign-in option. Local username and password sign-in stays available."
      />
      {!canManage && <Notice>Read-only. Editing authentication settings needs <strong>Manage Authentication Settings</strong>.</Notice>}
      {settingsQuery.isLoading && <Skeleton className="h-80" />}
      {settingsQuery.isError && <Notice tone="danger">{getApiErrorMessage(settingsQuery.error, "Authentication settings could not be loaded.")}</Notice>}
      {settingsQuery.data && <AuthSettingsForm settings={settingsQuery.data} canManage={canManage} />}
    </div>
  );
}

function AuthSettingsForm({ settings, canManage }: { settings: AuthSettings; canManage: boolean }) {
  const queryClient = useQueryClient();
  const [form, setForm] = useState(() => formFromSettings(settings));
  const [showSecret, setShowSecret] = useState(false);
  const update = <K extends keyof AuthForm>(field: K, value: AuthForm[K]) =>
    setForm(previous => ({ ...previous, [field]: value }));

  const save = useMutation({
    mutationFn: (payload: AuthForm & { use_environment_settings: false }) =>
      api.post<AuthSettings>("/admin/auth/microsoft", payload).then(response => response.data),
    onSuccess: data => {
      queryClient.setQueryData(QUERY_KEY, data);
      setForm(formFromSettings(data));
      toast({
        tone: "success",
        title: "Authentication settings saved",
        message: data.restart_required ? "Restart the API to apply the change." : "Settings already match the active API configuration.",
      });
    },
    onError: error => toast({ tone: "danger", title: "Authentication settings not saved", message: getApiErrorMessage(error) }),
  });

  const useEnvironment = useMutation({
    mutationFn: () => api.post<AuthSettings>("/admin/auth/microsoft", { use_environment_settings: true }).then(response => response.data),
    onSuccess: data => {
      queryClient.setQueryData(QUERY_KEY, data);
      setForm(formFromSettings(data));
      toast({
        tone: "success",
        title: "Environment settings selected",
        message: data.restart_required ? "Restart the API to apply the change." : "Settings already match the active API configuration.",
      });
    },
    onError: error => toast({ tone: "danger", title: "Environment settings not selected", message: getApiErrorMessage(error) }),
  });

  return (
    <Panel
      title={<span className="inline-flex items-center gap-2"><KeyRound className="size-4 text-fg-muted" aria-hidden />Microsoft Entra sign-in</span>}
      action={<StatusDot tone={settings.enabled ? "success" : "neutral"}>{settings.enabled ? "Enabled" : "Disabled"}</StatusDot>}
    >
      <form
        className="grid gap-5"
        onSubmit={event => {
          event.preventDefault();
          save.mutate({ ...form, use_environment_settings: false });
        }}
      >
        {settings.restart_required && (
          <Notice tone="warning">Settings are saved but not active yet. Restart the API to apply them.</Notice>
        )}
        <Notice>
          Entra values are read when the API starts. The client secret is never returned to this page. The saved secret is stored in the IFC SQLite database, which does not encrypt individual fields; restrict access to its data volume and encrypted backups.
        </Notice>
        {settings.source === "environment" ? (
          <Notice>Environment settings are active. Saving this form creates a database override; choose “Use environment settings” to return to the environment values.</Notice>
        ) : (
          <Notice>Database settings override the environment values until you select “Use environment settings”.</Notice>
        )}

        <Checkbox
          disabled={!canManage}
          checked={form.enabled}
          onChange={checked => update("enabled", checked)}
          label="Enable Microsoft Entra sign-in"
        />
        <div className="grid gap-4 md:grid-cols-2">
          <Field label="Tenant ID" required={form.enabled} hint="The single Entra tenant GUID allowed to sign in.">
            <Input disabled={!canManage} required={form.enabled} value={form.tenant_id} onChange={event => update("tenant_id", event.target.value)} autoComplete="off" />
          </Field>
          <Field label="Application (client) ID" required={form.enabled} hint="The app-registration client GUID.">
            <Input disabled={!canManage} required={form.enabled} value={form.client_id} onChange={event => update("client_id", event.target.value)} autoComplete="off" />
          </Field>
          <Field
            label="Client secret"
            required={form.enabled && (!settings.client_secret_configured || form.clear_client_secret)}
            hint={settings.client_secret_configured ? "A secret is saved. Leave blank to keep it, or enter a replacement." : "Required when sign-in is enabled."}
            className="md:col-span-2"
          >
            <div className="flex gap-2">
              <Input
                disabled={!canManage || form.clear_client_secret}
                type={showSecret ? "text" : "password"}
                required={form.enabled && (!settings.client_secret_configured || form.clear_client_secret)}
                value={form.client_secret}
                onChange={event => update("client_secret", event.target.value)}
                autoComplete="new-password"
                placeholder={settings.client_secret_configured ? "Saved secret; blank keeps the current value" : "Enter the Entra app-registration secret"}
              />
              {canManage && (
                <Button size="icon" icon={showSecret ? EyeOff : Eye} aria-label={showSecret ? "Hide client secret" : "Show client secret"} onClick={() => setShowSecret(value => !value)} />
              )}
            </div>
          </Field>
          {settings.source === "database" && settings.client_secret_configured && (
            <Checkbox
              disabled={!canManage}
              checked={form.clear_client_secret}
              onChange={checked => setForm(previous => ({
                ...previous,
                client_secret: checked ? "" : previous.client_secret,
                clear_client_secret: checked,
              }))}
              label="Clear the saved client secret"
            />
          )}
          <Field
            label="Registered callback URI"
            required={form.enabled}
            hint="Must exactly match the Entra app registration and end in /api/v1/auth/microsoft/callback."
            className="md:col-span-2"
          >
            <Input disabled={!canManage} required={form.enabled} value={form.callback_uri} onChange={event => update("callback_uri", event.target.value)} autoComplete="url" />
          </Field>
        </div>
        <div className="flex flex-wrap gap-2">
          {canManage && (
            <Button type="submit" variant="primary" icon={Save} loading={save.isPending || useEnvironment.isPending}>
              Save authentication settings
            </Button>
          )}
          {canManage && settings.source === "database" && (
            <Button
              icon={RotateCcw}
              disabled={save.isPending || useEnvironment.isPending}
              onClick={() => useEnvironment.mutate()}
            >
              Use environment settings
            </Button>
          )}
        </div>
      </form>
    </Panel>
  );
}
