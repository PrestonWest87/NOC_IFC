import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Clock, Download, Gauge, Globe, Save } from "lucide-react";
import { CsvImportControl } from "../../components/CsvImportControl";
import { SectionHeader } from "../../components/ui/SectionNav";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Checkbox, Field, Input, Select, Textarea } from "../../components/ui/Form";
import { Badge, Notice, StatusDot } from "../../components/ui/Badge";
import { Skeleton, Table, Td, Th } from "../../components/ui/Data";
import api, { getApiErrorMessage } from "../../utils/api";
import { hasActionPermission, type PermissionUser } from "../../utils/permissions";
import { toast } from "../../utils/toast";
import { csvSafe, downloadCsv, parseCsvRecords } from "../../utils/csv";
import { FiberNetworkDatabasePanel } from "./FiberNetworkDatabasePanel";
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
const csvFailed = (message: string) => toast({ tone: "danger", title: "CSV not imported", message });
const exportCsv = (filename: string, headers: readonly string[], rows: unknown[][]) =>
  downloadCsv(filename, headers, rows.map(row => row.map(value => csvSafe(String(value ?? "")))));

const RISK_CSV = ["setting", "value"] as const;
/** Risk settings from a setting,value CSV, merged onto the current ones; the server validates ranges on save. */
function riskFromCsv(text: string, current: RiskSettings): RiskSettings {
  const next: RiskSettings = { ...current };
  parseCsvRecords(text).forEach((row, index) => {
    const at = `CSV row ${index + 2}`;
    if (!("setting" in row) || !("value" in row)) throw new Error(`Risk scoring CSV needs the columns ${RISK_CSV.join(", ")}.`);
    if (row.value === "") return; // A blank value (as in the template) keeps the saved setting.
    if (row.setting === "scoring_mode") {
      if (!["auto", "manual", "hybrid"].includes(row.value)) throw new Error(`${at}: scoring_mode must be auto, manual, or hybrid.`);
      next.scoring_mode = row.value;
      return;
    }
    const field = RISK_FIELDS.find(entry => entry.key === row.setting);
    if (!field) throw new Error(`${at}: unknown setting "${row.setting}".`);
    const value = Number(row.value);
    if (row.value === "" || !Number.isFinite(value) || value < field.min || value > field.max) throw new Error(`${at}: ${field.key} must be a number from ${field.min} to ${field.max}.`);
    next[field.key] = value;
  });
  return next;
}

const SCHEDULER_CSV = ["key", "label", "schedule_type", "every_value", "unit", "run_at", "weekday", "enabled"] as const;
/**
 * Changed schedules from a scheduler CSV: each row names a job by key and overrides the cells it fills (label is
 * ignored). Unknown keys and malformed values throw; bounds are checked by the server on save.
 */
function schedulesFromCsv(text: string, jobs: SchedulerJob[]): { key: string; schedule: Schedule }[] {
  return parseCsvRecords(text).flatMap((row, index) => {
    const at = `CSV row ${index + 2}`;
    const job = jobs.find(entry => entry.key === row.key);
    if (!job) throw new Error(`${at}: unknown job key "${row.key ?? ""}".`);
    const schedule: Schedule = { ...job.schedule };
    if (row.schedule_type) {
      if (!["interval", "daily", "weekly"].includes(row.schedule_type)) throw new Error(`${at}: schedule_type must be interval, daily, or weekly.`);
      schedule.schedule_type = row.schedule_type as Schedule["schedule_type"];
    }
    if (row.every_value) {
      const every = Number(row.every_value);
      if (!Number.isInteger(every)) throw new Error(`${at}: every_value must be a whole number.`);
      schedule.every_value = every;
    }
    if (row.unit) schedule.unit = row.unit;
    if (row.run_at) {
      if (!/^\d{2}:\d{2}$/.test(row.run_at)) throw new Error(`${at}: run_at must be HH:MM (24-hour).`);
      schedule.run_at = row.run_at;
    }
    if (row.weekday) {
      const weekday = row.weekday.toLowerCase();
      if (!WEEKDAYS.includes(weekday)) throw new Error(`${at}: weekday must be a day name such as monday.`);
      schedule.weekday = weekday;
    }
    if (row.enabled) {
      const enabled = row.enabled.toLowerCase();
      if (!["true", "false"].includes(enabled)) throw new Error(`${at}: enabled must be true or false.`);
      schedule.enabled = enabled === "true";
    }
    return JSON.stringify(schedule) === JSON.stringify(job.schedule) ? [] : [{ key: job.key, schedule }];
  });
}

/** Operational defaults, notification routing, risk-scoring overrides, and scheduler timing, each gated by its own action grant. */
export function ApplicationSection({ user }: { user: PermissionUser | null }) {
  const canManageApp = hasActionPermission(user, "settings.application.manage");
  const canAdjustRisk = hasActionPermission(user, "risk.scoring.manage");
  const canManageScheduler = hasActionPermission(user, "settings.scheduler.manage");

  return (
    <div className="grid gap-5">
      <SectionHeader title="Application settings" description="Operational defaults, notification routing, risk-scoring controls, and background-job schedules." />
      {!canManageApp && !canAdjustRisk && !canManageScheduler && (
        <Notice>View-only. Editing requires the Manage Application Settings, Adjust Risk Scoring Overrides, or Manage Scheduler Settings action.</Notice>
      )}
      <FiberNetworkDatabasePanel user={user} />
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
        <Checkbox label="Enable failed-login alerts" checked={!!form.failed_login_alert_enabled} onChange={checked => update("failed_login_alert_enabled", checked)} />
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
  const importCsv = (text: string) => {
    try {
      save.mutate(riskFromCsv(text, initial));
    } catch (error) {
      csvFailed((error as Error).message);
    }
  };

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" icon={Download} className="h-9" onClick={() => exportCsv("risk_scoring.csv", RISK_CSV,
          [["scoring_mode", initial.scoring_mode || "auto"], ...RISK_FIELDS.map(field => [field.key, initial[field.key] ?? field.fallback])])}>Export CSV</Button>
        <CsvImportControl label="Risk scoring" mergeOnly pending={save.isPending} onImport={importCsv} onError={csvFailed}
          template={{ filename: "risk_scoring_template.csv", headers: RISK_CSV, rows: [["scoring_mode", ""], ...RISK_FIELDS.map(field => [field.key, ""])] }} />
        <span className="text-[11px] text-fg-muted">Columns setting, value. Filled settings are saved at once; blank or unlisted ones keep their saved values.</span>
      </div>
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
  // Backup status needs the Backup tab grant; without it the warning is simply not shown.
  const backupStatus = useQuery({
    queryKey: ["admin-backups-status"],
    queryFn: () => api.get<{ encryption_configured?: boolean }>("/admin/backups/status").then(r => r.data),
    retry: false,
  });
  const backupKeysMissing = backupStatus.data?.encryption_configured === false;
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

  // Saves each changed job in turn; a rejected job stops the import and earlier jobs stay saved (the API has no batch save).
  const importSchedules = useMutation({
    mutationFn: async (changes: { key: string; schedule: Schedule }[]) => {
      for (const [index, { key, schedule }] of changes.entries()) {
        try {
          await api.patch(`/application-settings/scheduler/jobs/${encodeURIComponent(key)}`, { schedule });
        } catch (error) {
          throw new Error(`${key}: ${getApiErrorMessage(error)}${index ? ` (${index} earlier job(s) saved)` : ""}`);
        }
      }
      return changes.length;
    },
    onSuccess: count => toast({ tone: "success", title: count ? `${count} schedule(s) saved` : "No schedule changes in the CSV", message: count ? "The worker applies changes within 30 seconds." : undefined }),
    onError: error => csvFailed((error as Error).message),
    onSettled: () => queryClient.invalidateQueries({ queryKey: ["scheduler-settings"] }),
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
        <>
        <div className="flex flex-wrap items-center gap-2 border-b border-line px-5 py-3">
          <Button size="sm" icon={Download} className="h-9" disabled={!jobs.length} onClick={() => exportCsv("scheduler.csv", SCHEDULER_CSV, jobs.map(job => [
            job.key, job.label, job.schedule.schedule_type, job.schedule.every_value, job.schedule.unit, job.schedule.run_at, job.schedule.weekday, job.schedule.enabled,
          ]))}>Export CSV</Button>
          <CsvImportControl label="Scheduler timing" mergeOnly pending={importSchedules.isPending} onError={csvFailed}
            template={{ filename: "scheduler_template.csv", headers: SCHEDULER_CSV, rows: jobs.map(job => [job.key, job.label]) }} onImport={text => {
            try {
              importSchedules.mutate(schedulesFromCsv(text, jobs));
            } catch (error) {
              csvFailed((error as Error).message);
            }
          }} />
          <span className="text-[11px] text-fg-muted">Rows match jobs by key; blank cells keep the current value and only changed jobs are saved.</span>
        </div>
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
                    {job.startup_run && <p className="mt-0.5 text-[11px] text-fg-secondary">Also runs at worker startup</p>}
                    {job.key === "database_backup" && backupKeysMissing && schedule.enabled && (
                      <p className="mt-0.5 text-[11px] text-accent-yellow">This job cannot run: the server has no backup encryption key.</p>
                    )}
                  </Td>
                  <Td>
                    {schedule.schedule_type === "interval" && job.min_value === job.max_value ? (
                      <span className="text-xs text-fg-secondary">Every {job.min_value} {schedule.unit} (fixed)</span>
                    ) : schedule.schedule_type === "interval" ? (
                      <Input aria-label={`${job.label} interval`} type="number" min={job.min_value} max={job.max_value} value={schedule.every_value ?? ""} className="h-8 w-28"
                        onChange={e => edit(job, { every_value: Number(e.target.value) })} />
                    ) : (
                      <div className="flex gap-2">
                        {schedule.schedule_type === "weekly" && (
                          <Select aria-label={`${job.label} weekday`} value={schedule.weekday} onChange={e => edit(job, { weekday: e.target.value })} className="w-36 shrink-0">
                            {WEEKDAYS.map(day => <option key={day} value={day} className="capitalize">{day[0].toUpperCase() + day.slice(1)}</option>)}
                          </Select>
                        )}
                        <Input aria-label={`${job.label} time`} type="time" value={schedule.run_at ?? ""} className="h-9 w-32 shrink-0" onChange={e => edit(job, { run_at: e.target.value })} />
                      </div>
                    )}
                  </Td>
                  <Td className="text-[11px] whitespace-nowrap">
                    {schedule.schedule_type === "interval" ? (job.min_value === job.max_value ? schedule.unit : `${schedule.unit} · ${job.min_value}–${job.max_value}`) : "America/Chicago"}
                  </Td>
                  <Td>
                    <Checkbox label={<span className="sr-only">{job.label} enabled</span>} checked={schedule.enabled} disabled={!job.can_disable}
                      onChange={checked => edit(job, { enabled: checked })} />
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
        </>
      )}
    </Panel>
  );
}
