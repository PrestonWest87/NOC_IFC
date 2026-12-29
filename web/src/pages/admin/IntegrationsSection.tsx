import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Cpu, Eye, EyeOff, Mail, PlugZap, Save, Send } from "lucide-react";
import { SectionHeader } from "../../components/ui/SectionNav";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { ConfirmButton } from "../../components/ui/ConfirmButton";
import { Checkbox, Field, Input, Select } from "../../components/ui/Form";
import { Notice, StatusDot } from "../../components/ui/Badge";
import { Skeleton } from "../../components/ui/Data";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";

type Provider = "openai_compatible" | "ollama_openai" | "ollama_native" | "vllm";
type Config = {
  llm_endpoint?: string;
  llm_provider?: Provider;
  llm_api_key?: string;
  llm_api_key_configured?: boolean;
  llm_model_name?: string;
  llm_context_window?: number;
  llm_enable_thinking?: boolean | null;
  llm_regional_weather_brief_enable_thinking?: boolean | null;
  llm_global_brief_enable_thinking?: boolean | null;
  llm_unified_brief_enable_thinking?: boolean | null;
  llm_internal_brief_enable_thinking?: boolean | null;
  llm_resource_brief_enable_thinking?: boolean | null;
  llm_infrastructure_stability_brief_enable_thinking?: boolean | null;
  is_active?: boolean;
  smtp_server?: string;
  smtp_port?: number;
  smtp_username?: string;
  smtp_password_configured?: boolean;
  smtp_sender?: string;
  smtp_recipient?: string;
  smtp_enabled?: boolean;
};
type Form = {
  llm_endpoint: string;
  llm_provider: Provider;
  llm_api_key: string;
  llm_model_name: string;
  llm_context_window: number;
  llm_enable_thinking: boolean | null;
  llm_regional_weather_brief_enable_thinking: boolean | null;
  llm_global_brief_enable_thinking: boolean | null;
  llm_unified_brief_enable_thinking: boolean | null;
  llm_internal_brief_enable_thinking: boolean | null;
  llm_resource_brief_enable_thinking: boolean | null;
  llm_infrastructure_stability_brief_enable_thinking: boolean | null;
  is_active: boolean;
  smtp_server: string;
  smtp_port: number;
  smtp_username: string;
  smtp_password: string;
  smtp_sender: string;
  smtp_recipient: string;
  smtp_enabled: boolean;
};
type TestResult = { success: boolean; message: string };

const PROVIDERS: Record<Provider, { label: string; endpoint: string }> = {
  openai_compatible: { label: "OpenAI-compatible", endpoint: "https://api.openai.com/v1" },
  ollama_openai: { label: "Ollama (OpenAI-compatible API)", endpoint: "http://ollama:11434/v1" },
  ollama_native: { label: "Ollama (native API)", endpoint: "http://ollama:11434" },
  vllm: { label: "vLLM (OpenAI-compatible API)", endpoint: "http://vllm:8000/v1" },
};

type BriefThinkingField =
  | "llm_regional_weather_brief_enable_thinking"
  | "llm_global_brief_enable_thinking"
  | "llm_unified_brief_enable_thinking"
  | "llm_internal_brief_enable_thinking"
  | "llm_resource_brief_enable_thinking"
  | "llm_infrastructure_stability_brief_enable_thinking";

const BRIEF_THINKING_FIELDS: { field: BriefThinkingField; label: string }[] = [
  { field: "llm_regional_weather_brief_enable_thinking", label: "Regional Grid weather briefs" },
  { field: "llm_global_brief_enable_thinking", label: "Global Brief" },
  { field: "llm_unified_brief_enable_thinking", label: "Unified Brief" },
  { field: "llm_internal_brief_enable_thinking", label: "Internal Risk Brief" },
  { field: "llm_resource_brief_enable_thinking", label: "Resource Readiness Brief" },
  { field: "llm_infrastructure_stability_brief_enable_thinking", label: "Infrastructure Stability Brief" },
];

const parseThinkingOverride = (value: string): boolean | null =>
  value === "enabled" ? true : value === "disabled" ? false : null;

const formFromConfig = (config: Config): Form => ({
  llm_endpoint: config.llm_endpoint || "",
  llm_provider: config.llm_provider || "openai_compatible",
  llm_api_key: config.llm_api_key || "",
  llm_model_name: config.llm_model_name || "",
  llm_context_window: config.llm_context_window ?? 128000,
  llm_enable_thinking: config.llm_enable_thinking ?? null,
  llm_regional_weather_brief_enable_thinking: config.llm_regional_weather_brief_enable_thinking ?? null,
  llm_global_brief_enable_thinking: config.llm_global_brief_enable_thinking ?? null,
  llm_unified_brief_enable_thinking: config.llm_unified_brief_enable_thinking ?? null,
  llm_internal_brief_enable_thinking: config.llm_internal_brief_enable_thinking ?? null,
  llm_resource_brief_enable_thinking: config.llm_resource_brief_enable_thinking ?? null,
  llm_infrastructure_stability_brief_enable_thinking: config.llm_infrastructure_stability_brief_enable_thinking ?? null,
  is_active: config.is_active ?? false,
  smtp_server: config.smtp_server || "",
  smtp_port: config.smtp_port ?? 587,
  smtp_username: config.smtp_username || "",
  smtp_password: "",
  smtp_sender: config.smtp_sender || "",
  smtp_recipient: config.smtp_recipient || "",
  smtp_enabled: config.smtp_enabled ?? false,
});

/** LLM provider and SMTP relay configuration. Read-only for non-administrators. */
export function IntegrationsSection({ readOnly }: { readOnly: boolean }) {
  const configQuery = useQuery({
    queryKey: ["settings-config"],
    queryFn: () => api.get<Config>("/settings/config").then(response => response.data),
    refetchInterval: 60000,
  });

  return (
    <div className="grid gap-5">
      <SectionHeader title="AI & integrations" description="The language model used for briefs and analysis, and the SMTP relay used for all IFC email." />
      {readOnly && <Notice>Read-only. Editing AI and SMTP configuration needs <strong>Manage AI, SMTP &amp; LLM Settings</strong>.</Notice>}
      {configQuery.isLoading && <Skeleton className="h-96" />}
      {configQuery.isError && <Notice tone="danger">{getApiErrorMessage(configQuery.error, "Configuration could not be loaded.")}</Notice>}
      {/* The form is initialized once; the periodic refetch only refreshes the "configured" flags so edits are not lost. */}
      {configQuery.data && <ConfigForm config={configQuery.data} readOnly={readOnly} />}
    </div>
  );
}

function ConfigForm({ config, readOnly }: { config: Config; readOnly: boolean }) {
  const queryClient = useQueryClient();
  const [form, setForm] = useState(() => formFromConfig(config));
  const [showKey, setShowKey] = useState(false);
  const [llmTest, setLlmTest] = useState<TestResult | null>(null);
  const [smtpRecipient, setSmtpRecipient] = useState("");
  const [smtpTest, setSmtpTest] = useState<TestResult | null>(null);
  const update = <K extends keyof Form>(field: K, value: Form[K]) => setForm(previous => ({ ...previous, [field]: value }));

  const save = useMutation({
    mutationFn: (data: Partial<Form> & { clear_llm_api_key?: boolean }) => {
      const { clear_llm_api_key, ...payload } = data;
      // A blank key or password keeps the saved secret; clearing the key sends an explicit empty string.
      if (clear_llm_api_key) payload.llm_api_key = "";
      else if (!String(payload.llm_api_key || "").trim()) delete payload.llm_api_key;
      if (!String(payload.smtp_password || "").trim()) delete payload.smtp_password;
      return api.post("/admin/config", payload);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["settings-config"] });
      toast({ tone: "success", title: "Configuration saved" });
    },
    onError: error => toast({ tone: "danger", title: "Configuration not saved", message: getApiErrorMessage(error) }),
  });

  const testLlm = useMutation({
    mutationFn: () => api.post<TestResult>("/llm/test-connection", {
      llm_provider: form.llm_provider,
      llm_endpoint: form.llm_endpoint,
      llm_api_key: form.llm_api_key,
      llm_model_name: form.llm_model_name,
      llm_enable_thinking: form.llm_enable_thinking,
    }).then(response => response.data),
    onSuccess: setLlmTest,
    onError: error => setLlmTest({ success: false, message: getApiErrorMessage(error) }),
  });
  const testSmtp = useMutation({
    mutationFn: () => api.post<{ message?: string }>("/admin/config/test-email", { recipient: smtpRecipient.trim() }).then(response => response.data),
    onSuccess: data => setSmtpTest({ success: true, message: data.message || "Test email sent." }),
    onError: error => setSmtpTest({ success: false, message: getApiErrorMessage(error, "Test email could not be sent.") }),
  });

  return (
    <>
      <Panel title={<span className="inline-flex items-center gap-2"><Cpu className="size-4 text-fg-muted" aria-hidden />Language model</span>}
        action={<StatusDot tone={form.is_active ? "success" : "neutral"}>{form.is_active ? "AI enabled" : "AI disabled"}</StatusDot>}>
        <div className="grid gap-4 md:grid-cols-2 3xl:grid-cols-3">
          <Field label="Provider">
            <Select disabled={readOnly} value={form.llm_provider} onChange={e => update("llm_provider", e.target.value as Provider)}>
              {(Object.keys(PROVIDERS) as Provider[]).map(id => <option key={id} value={id}>{PROVIDERS[id].label}</option>)}
            </Select>
          </Field>
          <Field label="Base endpoint" hint="Must be reachable from the API container; in Docker use the service name or host gateway, not localhost.">
            <Input disabled={readOnly} value={form.llm_endpoint} onChange={e => update("llm_endpoint", e.target.value)} placeholder={PROVIDERS[form.llm_provider].endpoint} />
          </Field>
          <Field label="Model name">
            <Input disabled={readOnly} value={form.llm_model_name} onChange={e => update("llm_model_name", e.target.value)} placeholder={form.llm_provider.startsWith("ollama") ? "qwen3:8b" : "model name"} />
          </Field>
          <Field label="API key" hint="Optional for local providers. A saved key is reused only with its saved provider; saving a different provider clears it unless you enter a replacement.">
            <div className="flex gap-2">
              <Input disabled={readOnly} type={showKey ? "text" : "password"} value={form.llm_api_key} autoComplete="off" onChange={e => update("llm_api_key", e.target.value)}
                placeholder={config.llm_api_key_configured ? "Saved key; reused for the saved provider" : "Optional for local providers"} />
              {!readOnly && <Button size="icon" icon={showKey ? EyeOff : Eye} aria-label={showKey ? "Hide API key" : "Show API key"} onClick={() => setShowKey(value => !value)} />}
            </div>
          </Field>
          <Field label="Context window" hint="Tokens; briefs size their batches to fit.">
            <Input disabled={readOnly} type="number" min={4096} step={4096} value={form.llm_context_window} onChange={e => update("llm_context_window", Number(e.target.value))} />
          </Field>
          {form.llm_provider === "vllm" && (
            <Field label="Reasoning / thinking mode" hint="Sent to vLLM as chat_template_kwargs.enable_thinking. Provider default leaves the request field unset.">
              <Select
                disabled={readOnly}
                value={form.llm_enable_thinking === true ? "enabled" : form.llm_enable_thinking === false ? "disabled" : "default"}
                onChange={e => update(
                  "llm_enable_thinking",
                  e.target.value === "default" ? null : e.target.value === "enabled",
                )}
              >
                <option value="default">Provider default</option>
                <option value="enabled">Enable reasoning</option>
                <option value="disabled">Disable reasoning</option>
              </Select>
            </Field>
          )}
        </div>
        <div className="mt-4 border-t border-line pt-4">
          <h3 className="text-sm font-semibold text-fg">Reasoning per large brief</h3>
          <p className="mt-1 text-xs text-fg-muted">
            These vLLM-only settings override the global reasoning mode for that brief. Inherit uses the global setting;
            if reasoning is enabled, requests use the full provider-reported output allowance, subject to remaining context.
            The Weather &amp; Hazard SITREP email is data-rendered and does not make an LLM request.
          </p>
          <div className="mt-3 grid gap-4 md:grid-cols-2 3xl:grid-cols-3">
            {BRIEF_THINKING_FIELDS.map(({ field, label }) => (
              <Field key={field} label={label}>
                <Select
                  disabled={readOnly}
                  value={form[field] === true ? "enabled" : form[field] === false ? "disabled" : "inherit"}
                  onChange={event => update(field, parseThinkingOverride(event.target.value))}
                >
                  <option value="inherit">Inherit global mode</option>
                  <option value="enabled">Enable reasoning</option>
                  <option value="disabled">Disable reasoning</option>
                </Select>
              </Field>
            ))}
          </div>
        </div>
        <p className="mt-4 text-[11px] text-fg-muted">
          Ollama native uses <code className="font-mono">/api/chat</code>; Ollama OpenAI-compatible and vLLM use <code className="font-mono">/v1/chat/completions</code>.
        </p>
        {form.llm_provider === "vllm"
          && form.llm_model_name.toLowerCase().includes("qwen3.8")
          && form.llm_enable_thinking === null
          && form.llm_global_brief_enable_thinking === null && (
          <p className="mt-2 text-[11px] text-fg-muted">
            Global Brief mapping and reduction default to reasoning disabled for Qwen3.8 when both settings inherit; an explicit global or Global Brief selection overrides that default.
          </p>
        )}
        <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-line pt-4">
          <Checkbox label="Enable AI" disabled={readOnly} checked={form.is_active} onChange={checked => update("is_active", checked)} />
          {!readOnly && <Button size="sm" icon={PlugZap} loading={testLlm.isPending} onClick={() => { setLlmTest(null); testLlm.mutate(); }}>Test connection</Button>}
          {!readOnly && config.llm_api_key_configured && (
            <ConfirmButton size="sm" variant="ghost" className="text-accent-red" confirmTitle="Clear the saved API key?" confirmDescription="The saved key is removed immediately. Local providers that need no key keep working."
              confirmLabel="Clear key" disabled={save.isPending} onConfirm={() => { update("llm_api_key", ""); save.mutate({ clear_llm_api_key: true }); }}>Clear saved API key</ConfirmButton>
          )}
        </div>
        {llmTest && <Notice tone={llmTest.success ? "success" : "danger"} className="mt-3"><strong>{llmTest.success ? "Connected" : "Connection failed"}</strong> — {llmTest.message}</Notice>}
      </Panel>

      <Panel title={<span className="inline-flex items-center gap-2"><Mail className="size-4 text-fg-muted" aria-hidden />SMTP relay</span>}
        description="Used for all IFC email: operational messages, scheduled email, alerts, and recovery messages."
        action={<StatusDot tone={form.smtp_enabled ? "success" : "neutral"}>{form.smtp_enabled ? "SMTP enabled" : "SMTP disabled"}</StatusDot>}>
        <div className="grid gap-4 md:grid-cols-2 3xl:grid-cols-3">
          <Field label="Server"><Input disabled={readOnly} value={form.smtp_server} onChange={e => update("smtp_server", e.target.value)} placeholder="smtp.example.com" /></Field>
          <Field label="Port"><Input disabled={readOnly} type="number" min={1} max={65535} value={form.smtp_port} onChange={e => update("smtp_port", Number(e.target.value))} /></Field>
          <Field label="Username"><Input disabled={readOnly} value={form.smtp_username} autoComplete="off" onChange={e => update("smtp_username", e.target.value)} /></Field>
          <Field label="Password">
            <Input disabled={readOnly} type="password" value={form.smtp_password} autoComplete="new-password" onChange={e => update("smtp_password", e.target.value)}
              placeholder={config.smtp_password_configured ? "Saved password; blank keeps it" : "Optional for relay"} />
          </Field>
          <Field label="Sender"><Input disabled={readOnly} value={form.smtp_sender} onChange={e => update("smtp_sender", e.target.value)} placeholder="noc@example.com" /></Field>
          <Field label="Fallback recipient"><Input disabled={readOnly} value={form.smtp_recipient} onChange={e => update("smtp_recipient", e.target.value)} placeholder="admin@example.com" /></Field>
        </div>
        <div className="mt-4 border-t border-line pt-4">
          <Checkbox label="Enable SMTP" disabled={readOnly} checked={form.smtp_enabled} onChange={checked => update("smtp_enabled", checked)} />
        </div>
        {!readOnly && (
          <div className="mt-4 grid gap-2 border-t border-line pt-4">
            <div className="flex max-w-xl flex-col gap-2 sm:flex-row sm:items-end">
              <Field label="Send a test email" hint="Uses the saved settings; save first." className="flex-1">
                <Input type="email" value={smtpRecipient} disabled={testSmtp.isPending} onChange={e => setSmtpRecipient(e.target.value)} placeholder="your.address@example.com" />
              </Field>
              <Button icon={Send} disabled={!smtpRecipient.trim()} loading={testSmtp.isPending} onClick={() => { setSmtpTest(null); testSmtp.mutate(); }} className="sm:mb-[22px]">Send test</Button>
            </div>
            {smtpTest && <Notice tone={smtpTest.success ? "success" : "danger"}>{smtpTest.message}</Notice>}
          </div>
        )}
      </Panel>

      {!readOnly && (
        <div className="flex justify-end">
          <Button variant="primary" icon={Save} loading={save.isPending} onClick={() => save.mutate(form, { onSuccess: () => update("smtp_password", "") })}>Save configuration</Button>
        </div>
      )}
    </>
  );
}
