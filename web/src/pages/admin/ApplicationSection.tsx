import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Clock, Gauge, Globe, Save } from "lucide-react";
import { SectionHeader } from "../../components/ui/SectionNav";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Checkbox, Field, Input, Select, Textarea } from "../../components/ui/Form";
import { Badge, Notice, StatusDot } from "../../components/ui/Badge";
import { Skeleton, Table, Td, Th } from "../../components/ui/Data";
import api, { getApiErrorMessage } from "../../utils/api";
import { hasActionPermission, type PermissionUser } from "../../utils/permissions";
import { toast } from "../../utils/toast";
import { NotificationSettingsPanel } from "./NotificationSettingsPanel";

type ApplicationSettings = {
  public_app_url?: string;
  tech_stack?: string;
  monitored_asns?: string;
  failed_login_alert_enabled?: boolean;
  failed_login_alert_recipients?: string;
  failed_login_alert_threshold?: number;
  failed_login_alert_window_minutes?: number;
  [field: string]: unknown;
};
type RiskSettings = { scoring_mode?: string; [field: string]: unknown };
type Schedule = { schedule_type: "interval" | "daily" | "weekly"; every_value?: number; unit?: string; run_at?: string; weekday?: string; timezone?: string; enabled: boolean };
type SchedulerJob = { key: string; label: string; description: string; schedule: Schedule; min_value?: number; max_value?: number; can_disable: boolean; startup_run: boolean };
type SchedulerResponse = { jobs?: SchedulerJob[]; revision?: number; applied_revision?: number };

const WEEKDAYS = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"];
const RISK_FIELDS: { key: string; label: string; min: number; max: number; fallback: number }[] = [
  { key: "baseline_override_cyber", label: "Cyber baseline", min: 0, max: 5, fallback: 0 },
  { key: "baseline_override_phys", label: "Physical baseline", min: 0, max: 5, fallback: 0 },
  { key: "cyber_criticality_override", label: "Cyber criticality", min: 0, max: 5, fallback: 0 },
  { key: "cyber_lethality_override", label: "Cyber lethality", min: 0, max: 5, fallback: 0 },
  { key: "physical_criticality_override", label: "Physical criticality", min: 0, max: 5, fallback: 0 },
  { key: "physical_lethality_override", label: "Physical lethality", min: 0, max: 5, fallback: 0 },
  { key: "internal_criticality_override", label: "Internal criticality", min: 0, max: 5, fallback: 0 },
  { key: "internal_lethality_override", label: "Internal lethality", min: 0, max: 5, fallback: 0 },
  { key: "global_risk_offset", label: "Global risk offset", min: -3, max: 3, fallback: 0 },
  { key: "internal_risk_offset", label: "Internal risk offset", min: -3, max: 3, fallback: 0 },
  { key: "sys_countermeasures", label: "System countermeasures", min: 1, max: 5, fallback: 3 },
  { key: "net_countermeasures", label: "Network countermeasures", min: 1, max: 5, fallback: 3 },
];

const failed = (title: string) => (error: unknown) => toast({ tone: "danger", title, message: getApiErrorMessage(error) });

/** Operational defaults, notification routing, risk-scoring overrides, and scheduler timing, each gated by its own action grant. */
export function ApplicationSection({ user }: { user: PermissionUser | null }) {
  const canManageApp = hasActionPermission(user, "Action: Manage Application Settings");
  const canAdjustRisk = hasActionPermission(user, "Action: Adjust Risk Scoring Overrides");
  const canManageScheduler = hasActionPermission(user, "Action: Manage Scheduler Settings");

  return (
    <div className="grid gap-5">
      <SectionHeader title="Application settings" description="Operational defaults, notification routing, risk-scoring controls, and background-job schedules." />
      {!canManageApp && !canAdjustRisk && !canManageScheduler && (
        <Notice>View-only. Editing requires the Manage Application Settings, Adjust Risk Scoring Overrides, or Manage Scheduler Settings action.</Notice>
      )}
      {canManageApp && <DefaultsPanel />}
      {canManageApp && <NotificationSettingsPanel />}
      {canAdjustRisk && <RiskPanel />}
      {canManageScheduler && <SchedulerPanel />}
    </div>
  );
}

/** Invalidate everything that reads application or risk settings after a save. */
function useSettingsSave(path: string, queryKey: string, title: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (data: Record<string, unknown>) => api.put(path, data),
    onSuccess: () => {
      toast({ tone: "success", title });
      queryClient.invalidateQueries({ queryKey: [queryKey] });
      queryClient.invalidateQueries({ queryKey: ["sys-config"] });
      queryClient.invalidateQueries({ queryKey: ["executive-intel"] });
    },
    onError: failed("Settings not saved"),
  });
}

function DefaultsPanel() {
  const query = useQuery({ queryKey: ["application-settings"], queryFn: () => api.get<ApplicationSettings>("/application-settings").then(r => r.data) });
  return (
    <Panel title={<span className="inline-flex items-center gap-2"><Globe className="size-4 text-fg-muted" aria-hidden />Application defaults and sign-in alerts</span>}>
      {query.isLoading ? <Skeleton className="h-48" /> : query.isError ? <Notice tone="danger">{getApiErrorMessage(query.error, "Application settings could not be loaded.")}</Notice>
        : query.data && <DefaultsForm key={query.dataUpdatedAt} initial={query.data} />}
    </Panel>
  );
}

function DefaultsForm({ initial }: { initial: ApplicationSettings }) {
  const [form, setForm] = useState(initial);
  const save = useSettingsSave("/application-settings", "application-settings", "Application settings saved");
  const update = (field: keyof ApplicationSettings, value: unknown) => setForm(previous => ({ ...previous, [field]: value }));

  return (
    <div className="grid gap-4">
      <div className="grid gap-4 md:grid-cols-3">
        <Field label="Public application address" hint="Used in links inside outgoing email."><Input type="url" value={form.public_app_url || ""} onChange={e => update("public_app_url", e.target.value)} placeholder="https://noc.example.com" /></Field>
        <Field label="Technology stack"><Input value={form.tech_stack || ""} onChange={e => update("tech_stack", e.target.value)} /></Field>
        <Field label="Monitored ASNs"><Input value={form.monitored_asns || ""} onChange={e => update("monitored_asns", e.target.value)} /></Field>
      </div>
      <div className="grid gap-4 border-t border-line pt-4">
        <Checkbox label="Enable failed-login alerts" checked={!!form.failed_login_alert_enabled} onChange={e => update("failed_login_alert_enabled", e.target.checked)} />
        <div className="grid gap-4 md:grid-cols-[2fr_1fr_1fr]">
          <Field label="Recipients"><Textarea className="min-h-16" value={form.failed_login_alert_recipients || ""} onChange={e => update("failed_login_alert_recipients", e.target.value)} placeholder="security@example.com" /></Field>
          <Field label="Failed attempts" hint="2–100"><Input type="number" min={2} max={100} value={form.failed_login_alert_threshold ?? 5} onChange={e => update("failed_login_alert_threshold", Number(e.target.value))} /></Field>
          <Field label="Window (minutes)" hint="1–60"><Input type="number" min={1} max={60} value={form.failed_login_alert_window_minutes ?? 5} onChange={e => update("failed_login_alert_window_minutes", Number(e.target.value))} /></Field>
        </div>
      </div>
      <div><Button size="sm" variant="primary" icon={Save} loading={save.isPending} onClick={() => save.mutate(form)}>Save application defaults</Button></div>
    </div>
  );
}

function RiskPanel() {
  const query = useQuery({ queryKey: ["risk-scoring-settings"], queryFn: () => api.get<RiskSettings>("/application-settings/risk-scoring").then(r => r.data) });
  return (
    <Panel title={<span className="inline-flex items-center gap-2"><Gauge className="size-4 text-fg-muted" aria-hidden />Risk-scoring overrides</span>}
      description="Used by subsequent scoring runs. Zero leaves the corresponding baseline or override unset.">
      {query.isLoading ? <Skeleton className="h-48" /> : query.isError ? <Notice tone="danger">{getApiErrorMessage(query.error, "Risk-scoring settings could not be loaded.")}</Notice>
        : query.data && <RiskForm key={query.dataUpdatedAt} initial={query.data} />}
    </Panel>
  );
}

function RiskForm({ initial }: { initial: RiskSettings }) {
  const [form, setForm] = useState(initial);
  const save = useSettingsSave("/application-settings/risk-scoring", "risk-scoring-settings", "Risk scoring saved");
  const update = (field: string, value: unknown) => setForm(previous => ({ ...previous, [field]: value }));

  return (
    <div className="grid gap-4">
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4">
        <Field label="Scoring mode">
          <Select value={form.scoring_mode || "auto"} onChange={e => update("scoring_mode", e.target.value)}>
            <option value="auto">Auto</option><option value="manual">Manual</option><option value="hybrid">Hybrid</option>
          </Select>
        </Field>
        {RISK_FIELDS.map(field => (
          <Field key={field.key} label={field.label} hint={`${field.min} to ${field.max}`}>
            <Input type="number" min={field.min} max={field.max} value={Number(form[field.key] ?? field.fallback)} onChange={e => update(field.key, Number(e.target.value))} />
          </Field>
        ))}
      </div>
      <div><Button size="sm" variant="primary" icon={Save} loading={save.isPending} onClick={() => save.mutate(form)}>Save risk scoring</Button></div>
    </div>
  );
}

function SchedulerPanel() {
  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: ["scheduler-settings"],
    queryFn: () => api.get<SchedulerResponse>("/application-settings/scheduler").then(r => r.data),
    refetchInterval: 30000,
  });
  // Edited jobs only; every other job shows the latest server schedule from the 30-second refresh.
  const [drafts, setDrafts] = useState<Record<string, Schedule>>({});

  const save = useMutation({
    mutationFn: ({ key, schedule }: { key: string; schedule: Schedule }) => api.patch(`/application-settings/scheduler/jobs/${encodeURIComponent(key)}`, { schedule }),
    onSuccess: (_response, { key }) => {
      toast({ tone: "success", title: "Schedule saved", message: "The worker applies changes within 30 seconds." });
      setDrafts(previous => {
        const next = { ...previous };
        delete next[key];
        return next;
      });
      queryClient.invalidateQueries({ queryKey: ["scheduler-settings"] });
    },
    onError: failed("Schedule not saved"),
  });

  const edit = (job: SchedulerJob, patch: Partial<Schedule>) =>
    setDrafts(previous => ({ ...previous, [job.key]: { ...(previous[job.key] ?? job.schedule), ...patch } }));

  const jobs = query.data?.jobs ?? [];
  const current = query.data && query.data.revision === query.data.applied_revision;

  return (
    <Panel flush title={<span className="inline-flex items-center gap-2"><Clock className="size-4 text-fg-muted" aria-hidden />Scheduler timing</span>}
      description="Changes reload in the worker within 30 seconds. Bounds protect escalation SLAs and upstream limits; escalation cannot be disabled."
      action={query.data && <StatusDot tone={current ? "success" : "warning"} pulse={!current}>{current ? "Worker schedule is current" : `Applying revision ${query.data.revision} (worker on ${query.data.applied_revision})`}</StatusDot>}>
      {query.isLoading ? <div className="p-5"><Skeleton className="h-64" /></div> : query.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(query.error, "Scheduler settings could not be loaded.")}</Notice></div> : (
        <Table minWidth={900}>
          <thead><tr><Th>Job</Th><Th>Schedule</Th><Th>Bounds</Th><Th>Enabled</Th><Th className="w-24" /></tr></thead>
          <tbody>
            {jobs.map(job => {
              const schedule = drafts[job.key] ?? job.schedule;
              const dirty = job.key in drafts;
              return (
                <tr key={job.key} className="align-top">
                  <Td>
                    <p className="font-medium text-fg">{job.label}{dirty && <Badge tone="warning" className="ml-2">Unsaved</Badge>}</p>
                    <p className="mt-0.5 text-[11px] text-fg-muted">{job.description}</p>
                    {job.startup_run && <p className="mt-0.5 text-[11px] text-accent-yellow">Also runs at worker startup</p>}
                  </Td>
                  <Td>
                    {schedule.schedule_type === "interval" ? (
                      <Input aria-label={`${job.label} interval`} type="number" min={job.min_value} max={job.max_value} value={schedule.every_value ?? ""} className="h-8 w-28"
                        onChange={e => edit(job, { every_value: Number(e.target.value) })} />
                    ) : (
                      <div className="flex gap-2">
                        {schedule.schedule_type === "weekly" && (
                          <Select aria-label={`${job.label} weekday`} value={schedule.weekday} onChange={e => edit(job, { weekday: e.target.value })} className="w-36">
                            {WEEKDAYS.map(day => <option key={day} value={day} className="capitalize">{day[0].toUpperCase() + day.slice(1)}</option>)}
                          </Select>
                        )}
                        <Input aria-label={`${job.label} time`} type="time" value={schedule.run_at ?? ""} className="h-9 w-32" onChange={e => edit(job, { run_at: e.target.value })} />
                      </div>
                    )}
                  </Td>
                  <Td className="text-[11px] whitespace-nowrap">
                    {schedule.schedule_type === "interval" ? `${schedule.unit} · ${job.min_value}–${job.max_value}` : "America/Chicago"}
                  </Td>
                  <Td>
                    <Checkbox label={<span className="sr-only">{job.label} enabled</span>} checked={schedule.enabled} disabled={!job.can_disable}
                      onChange={e => edit(job, { enabled: e.target.checked })} />
                  </Td>
                  <Td>
                    <Button size="sm" variant={dirty ? "primary" : "secondary"} icon={Save} disabled={!dirty || save.isPending}
                      onClick={() => save.mutate({ key: job.key, schedule })}>Save</Button>
                  </Td>
                </tr>
              );
            })}
          </tbody>
        </Table>
      )}
    </Panel>
  );
}
