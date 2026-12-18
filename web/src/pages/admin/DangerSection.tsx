import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { BellOff, CloudOff, Database, Eraser, ShieldAlert, Trash2, Wrench, type LucideIcon } from "lucide-react";
import { SectionHeader } from "../../components/ui/SectionNav";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { ConfirmButton } from "../../components/ui/ConfirmButton";
import { Checkbox, Field, Input, Select } from "../../components/ui/Form";
import { Notice } from "../../components/ui/Badge";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";

type Action = {
  key: string;
  label: string;
  /** What the server actually deletes (see DangerZoneCommands / SqliteDangerZoneStore). */
  description: string;
  endpoint: string;
  icon: LucideIcon;
  success: string;
  /** Word the operator must type to confirm. */
  confirmWord?: string;
  /** The AIOps clear actions need Clear AIOps Data instead of Danger Zone. */
  aiops?: boolean;
};

const ACTIONS: Action[] = [
  { key: "crime", label: "Clear crime data", description: "Deletes every perimeter crime incident.", endpoint: "/admin/nuke/crime", icon: ShieldAlert, success: "Crime data cleared", confirmWord: "CLEAR" },
  { key: "weather", label: "Clear weather data", description: "Deletes regional hazards and the cached hazard map layers, and resets every site's SPC risk to None.", endpoint: "/admin/nuke/weather", icon: CloudOff, success: "Weather data cleared", confirmWord: "CLEAR" },
  { key: "alerts", label: "Clear SolarWinds alerts", description: "Deletes every stored SolarWinds alert, active and historical, from the AIOps board.", endpoint: "/rca/nuke-alerts", icon: BellOff, success: "Alerts cleared", confirmWord: "CLEAR", aiops: true },
  { key: "events", label: "Clear timeline events", description: "Deletes every RCA timeline event.", endpoint: "/rca/clear-events", icon: Eraser, success: "Timeline events cleared", confirmWord: "CLEAR", aiops: true },
  { key: "maintenance", label: "Run retention cleanup", description: "Runs the scheduled retention cleanup now: deletes articles, alerts, hazards, outages, and other records older than their retention windows. Pinned articles are kept.", endpoint: "/admin/maintenance", icon: Wrench, success: "Retention cleanup finished" },
];

/** Tables the server allows clearing in bulk, by model name. */
const CLEARABLE_MODELS: { model: string; label: string; note?: string }[] = [
  { model: "Article", label: "Articles" },
  { model: "ExtractedIOC", label: "Extracted IOCs" },
  { model: "CloudOutage", label: "Cloud outages" },
  { model: "FeedSource", label: "RSS feeds" },
  { model: "Keyword", label: "Scoring keywords" },
  { model: "MonitoredLocation", label: "Monitored locations", note: "also deletes every site contact" },
];

/** Models the server allows deleting by ID. */
const DELETABLE_MODELS = [
  { model: "Keyword", label: "Keyword" },
  { model: "FeedSource", label: "RSS feed" },
  { model: "SavedReport", label: "Saved report" },
];

/**
 * Irreversible data actions: database actions need Danger Zone Operations, the two AIOps clears need Clear AIOps Data, matching
 * their routes. Every action is confirmed in a dialog, destructive ones by typing a word.
 */
export function DangerSection({ canExecute, canClearAiops }: { canExecute: boolean; canClearAiops: boolean }) {
  const actions = ACTIONS.filter(action => (action.aiops ? canClearAiops : canExecute));
  return (
    <div className="grid gap-5">
      <SectionHeader title="Danger zone" description="Irreversible data operations." />
      {actions.length === 0 ? <Notice>Destructive database actions need <strong>Danger Zone Operations</strong>; clearing AIOps alerts and events needs <strong>Clear AIOps Data</strong>.</Notice> : (
        <>
          {canExecute && <FiberTopologyDiagnostic />}
          <Notice tone="danger">These actions cannot be undone. Take an encrypted full backup in Backup & restore first (it needs the backup encryption keys set in the deployment environment).</Notice>
          {canExecute && <ClearTables />}
          <Panel flush title="Clear operational data">
            <ul className="divide-y divide-line">
              {actions.map(action => <ActionRow key={action.key} action={action} />)}
            </ul>
          </Panel>
          {canExecute && <DeleteRecord />}
        </>
      )}
    </div>
  );
}

type TopologyDiagnosticResponse = {
  status: string;
  cableRowsChecked: number;
  startEndpointsMatched: number;
  startEndpointsUnmatched: number;
  endEndpointsMatched: number;
  endEndpointsUnmatched: number;
  ambiguousEndpoints: number;
  truncated: boolean;
  examples: {
    cableId: string;
    spanNumber: string | null;
    sectionId: string | null;
    endpoint: string;
    pointId: string | null;
    pointName: string | null;
    pointKindCode: string | null;
  }[];
  providerErrorNumber: number | null;
  message: string | null;
};

function FiberTopologyDiagnostic() {
  const [result, setResult] = useState<TopologyDiagnosticResponse | null>(null);
  const diagnostic = useMutation({
    mutationFn: async () => (await api.post<TopologyDiagnosticResponse>("/admin/fiber-network/topology-diagnostic")).data,
    onSuccess: setResult,
    onError: error => toast({ tone: "danger", title: "Fiber topology check failed", message: getApiErrorMessage(error) }),
  });
  const unmatched = (result?.startEndpointsUnmatched ?? 0) + (result?.endEndpointsUnmatched ?? 0);
  const tone = result?.status !== "AVAILABLE" ? "danger"
    : unmatched > 0 || (result?.ambiguousEndpoints ?? 0) > 0 ? "warning" : "success";

  return (
    <Panel title="Fiber topology check" description="Read-only check for exact endpoint matches from existing cable Shapes to splice subtype 1 or handhole subtype 6 point Shapes.">
      <div className="grid gap-3">
        <p className="text-[11px] text-fg-muted">Checks at most 500 existing cables (status 101) and matches only point subtypes 1 and 6. It runs only SELECTs and matches endpoint X/Y plus SRID exactly; it does not infer a nearby connection.</p>
        <Button size="sm" variant="secondary" loading={diagnostic.isPending} onClick={() => diagnostic.mutate()}>
          Run fiber topology check
        </Button>
        {result && (
          <div className="grid gap-3" role="status" aria-live="polite">
            <Notice tone={tone}>
              {result.status}: {result.cableRowsChecked} cable rows checked; starts matched {result.startEndpointsMatched}/{result.startEndpointsMatched + result.startEndpointsUnmatched}; ends matched {result.endEndpointsMatched}/{result.endEndpointsMatched + result.endEndpointsUnmatched}; {result.ambiguousEndpoints} ambiguous endpoints.
              {result.providerErrorNumber != null ? ` SQL error ${result.providerErrorNumber}.` : ""}
              {result.truncated ? " Sample limit reached; results are truncated." : ""}
            </Notice>
            {result.message && <p className="text-[11px] text-fg-secondary">{result.message}</p>}
            {result.examples.length > 0 && (
              <div className="max-h-64 overflow-auto rounded border border-line">
                <ul className="divide-y divide-line text-[11px]">
                  {result.examples.map((example, index) => (
                    <li key={`${example.cableId}-${example.endpoint}-${example.pointId ?? "unmatched"}-${index}`} className="px-3 py-2">
                      <strong>{example.endpoint}</strong> · span {example.spanNumber ?? "(none)"} · section {example.sectionId ?? "(none)"}
                      {" → "}{example.pointName ?? example.pointId ?? "no exact point match"}
                      {example.pointKindCode ? ` · subtype ${example.pointKindCode}` : ""}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </div>
    </Panel>
  );
}

function useDangerMutation<T>(mutationFn: (value: T) => Promise<unknown>, success: string, failure: string, onDone?: () => void) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn,
    onSuccess: () => {
      toast({ tone: "success", title: success });
      queryClient.invalidateQueries();
      onDone?.();
    },
    onError: error => toast({ tone: "danger", title: failure, message: getApiErrorMessage(error) }),
  });
}

function ClearTables() {
  const [selected, setSelected] = useState<string[]>([]);
  const clear = useDangerMutation((models: string[]) => api.post("/admin/nuke", models), "Tables cleared", "Tables not cleared", () => setSelected([]));
  const toggle = (model: string) => setSelected(current => current.includes(model) ? current.filter(item => item !== model) : [...current, model]);
  const names = CLEARABLE_MODELS.filter(item => selected.includes(item.model)).map(item => item.label);

  return (
    <Panel title={<span className="inline-flex items-center gap-2"><Database className="size-4 text-accent-red" aria-hidden />Clear tables</span>}
      description="Delete every row in the selected tables.">
      <div className="grid gap-x-6 gap-y-2 sm:grid-cols-2 xl:grid-cols-3">
        {CLEARABLE_MODELS.map(item => (
          <Checkbox key={item.model} checked={selected.includes(item.model)} onChange={() => toggle(item.model)}
            label={<span>{item.label}{item.note && <span className="text-fg-muted"> — {item.note}</span>}</span>} />
        ))}
      </div>
      <div className="mt-4 border-t border-line pt-4">
        <ConfirmButton size="sm" icon={Trash2} disabled={selected.length === 0} loading={clear.isPending} requireText="CLEAR"
          confirmTitle={`Clear ${selected.length} table${selected.length === 1 ? "" : "s"}?`} confirmDescription={`Every row is deleted from: ${names.join(", ")}.`}
          confirmLabel="Clear tables" onConfirm={() => clear.mutate(selected)}>Clear selected tables</ConfirmButton>
      </div>
    </Panel>
  );
}

function ActionRow({ action }: { action: Action }) {
  const run = useDangerMutation(() => api.post(action.endpoint), action.success, `${action.label} failed`);
  const Icon = action.icon;
  return (
    <li className="flex flex-col gap-3 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
      <div className="flex items-start gap-3">
        <Icon className="mt-0.5 size-4 shrink-0 text-accent-red" aria-hidden />
        <div>
          <p className="text-[13px] font-semibold text-fg">{action.label}</p>
          <p className="mt-0.5 max-w-prose text-xs text-fg-muted">{action.description}</p>
        </div>
      </div>
      <ConfirmButton size="sm" variant={action.confirmWord ? "danger" : "secondary"} loading={run.isPending} className="shrink-0"
        confirmTitle={`${action.label}?`} confirmDescription={action.description} confirmLabel={action.label} requireText={action.confirmWord}
        onConfirm={() => run.mutate(undefined)}>{action.label}</ConfirmButton>
    </li>
  );
}

function DeleteRecord() {
  const [record, setRecord] = useState({ model_name: DELETABLE_MODELS[0].model, record_id: "" });
  const remove = useDangerMutation(
    ({ model_name, record_id }: typeof record) => api.delete("/admin/record", { params: { model_name, record_id: Number(record_id) } }),
    "Record deleted", "Record not deleted", () => setRecord(current => ({ ...current, record_id: "" })),
  );
  const label = DELETABLE_MODELS.find(item => item.model === record.model_name)?.label ?? record.model_name;

  return (
    <Panel title={<span className="inline-flex items-center gap-2"><Trash2 className="size-4 text-accent-red" aria-hidden />Delete a single record</span>} description="Remove one row by type and ID.">
      <div className="grid items-end gap-3 sm:grid-cols-[220px_160px_auto]">
        <Field label="Record type">
          <Select value={record.model_name} onChange={e => setRecord({ ...record, model_name: e.target.value })}>
            {DELETABLE_MODELS.map(item => <option key={item.model} value={item.model}>{item.label}</option>)}
          </Select>
        </Field>
        <Field label="Record ID"><Input type="number" min={1} placeholder="123" value={record.record_id} onChange={e => setRecord({ ...record, record_id: e.target.value })} /></Field>
        <ConfirmButton icon={Trash2} loading={remove.isPending} disabled={!(Number(record.record_id) > 0)} className="justify-self-start"
          confirmTitle={`Delete ${label.toLowerCase()} #${record.record_id}?`} confirmDescription="The record is permanently removed." confirmLabel="Delete record"
          onConfirm={() => remove.mutate(record)}>Delete</ConfirmButton>
      </div>
    </Panel>
  );
}
