import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import axios from "axios";
import { Database, Download, FileJson, HardDrive, ShieldCheck, Trash2, Upload, X } from "lucide-react";
import { SectionHeader } from "../../components/ui/SectionNav";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { ConfirmButton } from "../../components/ui/ConfirmButton";
import { Field, FileInput } from "../../components/ui/Form";
import { Badge, Notice, StatusDot } from "../../components/ui/Badge";
import { EmptyState, Skeleton, Table, Td, Th } from "../../components/ui/Data";
import type { Tone } from "../../components/ui/tones";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";
import { cx } from "../../utils/cx";
import { RESTORE_ID_KEY } from "./restoreId";

type BackupStatus = { encryption_configured?: boolean; scheduled_policy?: string };
type Backup = { id: string; filename: string; created_at: string; kind: "manual" | "scheduled" | "pre-restore"; size_bytes: number };
type PreparationState = "queued" | "preparing" | "ready" | "error";
type StagedBackup = { stage_id: string; size_bytes: number; preparation_state?: PreparationState; preparation_percent?: number | null; preparation_message?: string; preparation_error?: string };
type RestoreStatus = { state?: string; percent?: number | null; message?: string; result?: { table_count?: number; model_restored?: boolean; pre_restore_backup?: string | null } };
type ImportCounts = { counts?: Record<string, number> };

const FINISHED = ["complete", "error"];
const KIND_LABELS: Record<Backup["kind"], string> = { scheduled: "Scheduled", "pre-restore": "Pre-restore safety", manual: "Manual" };
const STATE_TONES: Record<PreparationState, Tone> = { queued: "info", preparing: "warning", ready: "success", error: "danger" };

function formatBackupBytes(value: number): string {
  if (!Number.isFinite(value) || value < 0) return "Unknown size";
  if (value < 1024) return `${value} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let size = value / 1024;
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }
  return `${size.toFixed(1)} ${units[unit]}`;
}

const countSummary = (data: ImportCounts) => Object.entries(data.counts || {}).filter(([, count]) => count > 0).map(([table, count]) => `${table}: ${count}`).join(", ");
const failed = (title: string) => (error: unknown) => toast({ tone: "danger", title, message: getApiErrorMessage(error) });

function saveJson(data: unknown, filename: string) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Encrypted full backups, staged restore, live restore progress, and the legacy partial import/export tools. Needs Backup & Restore, like the API. */
export function BackupSection({ canManage }: { canManage: boolean }) {
  return (
    <div className="grid gap-5">
      <SectionHeader title="Backup & restore" description="Encrypted full snapshots of the database, restore with automatic safety backup, and legacy migration tools." />
      {!canManage ? <Notice>Backup and restore operations need the Backup & Restore permission.</Notice> : <BackupWorkspace />}
    </div>
  );
}

function BackupWorkspace() {
  const queryClient = useQueryClient();
  const [activeRestoreId, setActiveRestoreId] = useState(() => localStorage.getItem(RESTORE_ID_KEY) || sessionStorage.getItem(RESTORE_ID_KEY) || "");

  const statusQuery = useQuery({ queryKey: ["admin-backups-status"], queryFn: () => api.get<BackupStatus>("/admin/backups/status").then(r => r.data) });
  const encryptionReady = Boolean(statusQuery.data?.encryption_configured);

  const restoreQuery = useQuery({
    queryKey: ["admin-backup-restore-status", activeRestoreId],
    queryFn: () => api.post<RestoreStatus>("/restore-status", { restore_id: activeRestoreId }).then(r => r.data),
    enabled: Boolean(activeRestoreId),
    refetchInterval: query => FINISHED.includes(query.state.data?.state ?? "") ? false : 1500,
    retry: 3,
  });
  // A 404 means the server kept no status for this restore; treat it as no active restore.
  const restoreMissing = axios.isAxiosError(restoreQuery.error) && restoreQuery.error.response?.status === 404;
  const restoreId = restoreMissing ? "" : activeRestoreId;
  const restoreStatus = restoreId ? restoreQuery.data : undefined;

  useEffect(() => {
    if (activeRestoreId && !restoreMissing) {
      localStorage.setItem(RESTORE_ID_KEY, activeRestoreId);
      sessionStorage.removeItem(RESTORE_ID_KEY);
      return;
    }
    localStorage.removeItem(RESTORE_ID_KEY);
    sessionStorage.removeItem(RESTORE_ID_KEY);
    if (restoreMissing) toast({ tone: "info", title: "No saved status is available for that restore" });
  }, [activeRestoreId, restoreMissing]);

  useEffect(() => {
    if (!restoreId || !restoreStatus) return;
    console.info("[backup-restore] status", { restoreId, state: restoreStatus.state, percent: restoreStatus.percent, message: restoreStatus.message });
  }, [restoreId, restoreStatus]);

  // Announce the outcome once per restore when it finishes.
  const announced = useRef("");
  useEffect(() => {
    const state = restoreStatus?.state;
    if (!restoreId || !state || !FINISHED.includes(state) || announced.current === restoreId) return;
    announced.current = restoreId;
    if (state === "complete") toast({ tone: "success", title: "Restore completed", message: "Existing sessions were revoked; sign in again to continue.", duration: null });
    else toast({ tone: "danger", title: "Restore failed", message: restoreStatus?.message || "The current database was preserved or rolled back.", duration: null });
  }, [restoreId, restoreStatus]);

  const startRestore = useMutation({
    mutationFn: (stageId: string) => {
      console.info("[backup-restore] start requested", { stageId });
      return api.post<{ restore_id: string }>(`/admin/backups/staged/${encodeURIComponent(stageId)}/restore`).then(r => r.data);
    },
    onSuccess: (data, stageId) => {
      console.info("[backup-restore] start accepted", { stageId, restoreId: data.restore_id });
      announced.current = "";
      setActiveRestoreId(data.restore_id);
      toast({ tone: "warning", title: "Restore started", message: "API writes, scheduled jobs, and webhook intake are paused until it finishes." });
    },
    onError: (error, stageId) => {
      console.error("[backup-restore] start failed", {
        stageId,
        status: axios.isAxiosError(error) ? error.response?.status : undefined,
        message: (error as Error).message,
        detail: axios.isAxiosError(error) && typeof error.response?.data?.detail === "string" ? error.response.data.detail.slice(0, 300) : undefined,
      });
      failed("Restore did not start")(error);
    },
  });

  const dismissRestore = () => {
    setActiveRestoreId("");
    queryClient.removeQueries({ queryKey: ["admin-backup-restore-status"] });
  };

  return (
    <>
      <FullBackups status={statusQuery.data} encryptionReady={encryptionReady} />
      <RestorePanel
        encryptionReady={encryptionReady}
        restoreId={restoreId}
        restoreStatus={restoreStatus}
        starting={startRestore.isPending}
        onRestore={stageId => startRestore.mutate(stageId)}
        onDismiss={dismissRestore}
      />
      <LegacyTools />
    </>
  );
}

function FullBackups({ status, encryptionReady }: { status?: BackupStatus; encryptionReady: boolean }) {
  const queryClient = useQueryClient();
  const backupsQuery = useQuery({ queryKey: ["admin-backups"], queryFn: () => api.get<{ backups?: Backup[] }>("/admin/backups").then(r => r.data) });
  const refresh = () => queryClient.invalidateQueries({ queryKey: ["admin-backups"] });

  const create = useMutation({
    mutationFn: () => api.post<{ filename: string }>("/admin/backups").then(r => r.data),
    onSuccess: data => { toast({ tone: "success", title: "Encrypted backup created", message: data.filename }); refresh(); },
    onError: failed("Backup not created"),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api.delete(`/admin/backups/${encodeURIComponent(id)}`),
    onSuccess: () => { toast({ tone: "success", title: "Backup deleted" }); refresh(); },
    onError: failed("Backup not deleted"),
  });
  const download = async (id: string) => {
    try {
      const { data } = await api.post<{ url: string }>(`/admin/backups/${encodeURIComponent(id)}/download-link`);
      const link = document.createElement("a");
      link.href = data.url;
      link.download = id;
      link.style.display = "none";
      document.body.appendChild(link);
      link.click();
      link.remove();
    } catch (error) {
      failed("Backup not downloaded")(error);
    }
  };
  const backups = backupsQuery.data?.backups || [];

  return (
    <Panel flush title={<span className="inline-flex items-center gap-2"><HardDrive className="size-4 text-fg-muted" aria-hidden />Encrypted full backups</span>}
      description={<>Complete SQLite online snapshots of every table, sealed with authenticated AES-256-GCM. {status?.scheduled_policy || "Scheduled backups run Sunday at 00:00 America/Chicago; the latest three are kept."}</>}
      action={<Button size="sm" variant="primary" icon={HardDrive} disabled={!encryptionReady} loading={create.isPending} onClick={() => create.mutate()}>Create full backup</Button>}>
      {!encryptionReady && status && (
        <div className="border-b border-line px-5 py-3">
          <Notice tone="warning">
            Backups are turned off because the server has no encryption key. Whoever deploys the server needs to add one; then you can create and restore backups here.
            <span className="mt-1 block text-[11px] text-fg-muted">Deployment settings: <code className="font-mono">BACKUP_ENCRYPTION_KEYS</code>, <code className="font-mono">BACKUP_ENCRYPTION_ACTIVE_KEY_ID</code></span>
          </Notice>
        </div>
      )}
      {backupsQuery.isLoading ? <div className="p-5"><Skeleton className="h-32" /></div> : backups.length === 0 ? (
        <EmptyState icon={HardDrive} title="No encrypted full backups yet" />
      ) : (
        <Table minWidth={640}>
          <thead><tr><Th>Created (UTC)</Th><Th>Kind</Th><Th>Size</Th><Th className="text-right">Actions</Th></tr></thead>
          <tbody>
            {backups.map(backup => (
              <tr key={backup.id}>
                <Td className="font-mono text-[11px] text-fg">{new Date(backup.created_at).toLocaleString("en-US", { timeZone: "UTC" })}</Td>
                <Td><Badge tone={backup.kind === "manual" ? "accent" : backup.kind === "pre-restore" ? "warning" : "neutral"}>{KIND_LABELS[backup.kind] ?? backup.kind}</Badge></Td>
                <Td className="tabular-nums">{formatBackupBytes(backup.size_bytes)}</Td>
                <Td>
                  <div className="flex justify-end gap-1">
                    <Button size="sm" variant="ghost" icon={Download} onClick={() => download(backup.id)}>Download</Button>
                    {backup.kind !== "scheduled" && (
                      <ConfirmButton size="sm" variant="ghost" icon={Trash2} className="text-accent-red" disabled={remove.isPending}
                        confirmTitle={`Delete ${KIND_LABELS[backup.kind].toLowerCase()} backup?`} confirmDescription={backup.filename} confirmLabel="Delete backup"
                        onConfirm={() => remove.mutate(backup.id)}>Delete</ConfirmButton>
                    )}
                  </div>
                </Td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
      <p className="border-t border-line px-5 py-3 text-[11px] text-fg-muted">Manual backups are kept until deleted. Download copies to protected off-host storage; <code className="font-mono">.env</code> secrets are not included.</p>
    </Panel>
  );
}

function RestorePanel({ encryptionReady, restoreId, restoreStatus, starting, onRestore, onDismiss }: {
  encryptionReady: boolean;
  restoreId: string;
  restoreStatus?: RestoreStatus;
  starting: boolean;
  onRestore: (stageId: string) => void;
  onDismiss: () => void;
}) {
  const queryClient = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [uploadPercent, setUploadPercent] = useState<number | null>(null);

  const stagedQuery = useQuery({
    queryKey: ["admin-staged-backups"],
    queryFn: () => api.get<{ backups?: StagedBackup[] }>("/admin/backups/staged").then(r => r.data),
    // Poll only while the migrator is preparing a package.
    refetchInterval: query => (query.state.data?.backups || []).some(item => item.preparation_state === "queued" || item.preparation_state === "preparing") ? 1500 : false,
  });
  const refreshStaged = () => queryClient.invalidateQueries({ queryKey: ["admin-staged-backups"] });

  const stage = useMutation({
    mutationFn: (selected: File) => uploadBackup(selected, setUploadPercent),
    onSettled: () => setUploadPercent(null),
    onSuccess: data => {
      toast({ tone: "success", title: "Backup uploaded", message: `Restore preparation is ${data.preparation_state || "queued"}; status updates below.` });
      setFile(null);
      if (fileRef.current) fileRef.current.value = "";
      refreshStaged();
    },
    onError: failed("Backup not uploaded"),
  });
  const removeStage = useMutation({
    mutationFn: (stageId: string) => api.delete(`/admin/backups/staged/${encodeURIComponent(stageId)}`),
    onSuccess: () => { toast({ tone: "success", title: "Staged package removed" }); refreshStaged(); },
    onError: failed("Staged package not removed"),
  });

  const staged = stagedQuery.data?.backups || [];
  const finished = FINISHED.includes(restoreStatus?.state ?? "");
  const percent = Math.max(0, Math.min(100, restoreStatus?.percent ?? 0));

  return (
    <Panel title={<span className="inline-flex items-center gap-2"><Upload className="size-4 text-fg-muted" aria-hidden />Restore an encrypted backup</span>}
      description="Uploading authenticates the encryption tag, checks hashes, validates SQLite integrity, and prepares the database so the restore itself is quick.">
      <div className="grid gap-5">
        <p className="text-xs leading-5 text-fg-secondary">
          Restore accepts snapshots at the current schema revision; migrate older snapshots offline first. API writes, scheduled jobs, and webhook intake pause while the database is atomically replaced.
          Keep enough free disk space for the package, current database, temporary restore files, and pre-restore safety snapshot.
        </p>

        <div className="grid items-end gap-3 md:grid-cols-[minmax(0,1fr)_auto]">
          <Field label="Backup package (.nocbackup)"><FileInput ref={fileRef} accept=".nocbackup" onChange={e => setFile(e.target.files?.[0] || null)} /></Field>
          <Button variant="primary" icon={ShieldCheck} disabled={!file || !encryptionReady} loading={stage.isPending} onClick={() => file && stage.mutate(file)}>Validate & stage</Button>
        </div>
        {stage.isPending && uploadPercent !== null && (
          <ProgressBar label={uploadPercent < 100 ? `Uploading backup… ${uploadPercent}%` : "Upload complete. Decrypting, verifying, and preparing the database — large backups can take several minutes."}
            percent={uploadPercent} ariaLabel="Backup upload progress" />
        )}

        {restoreId && (
          <div className={cx("grid gap-3 rounded-sm border p-4", restoreStatus?.state === "error" ? "border-accent-red/50 bg-accent-red/5" : restoreStatus?.state === "complete" ? "border-accent-green/50 bg-accent-green/5" : "border-accent-yellow/50 bg-accent-yellow/5")}>
            <div className="flex items-center justify-between gap-3">
              <StatusDot tone={restoreStatus?.state === "error" ? "danger" : restoreStatus?.state === "complete" ? "success" : "warning"} pulse={!finished} className="text-xs font-semibold text-fg">
                {finished ? `Restore ${restoreStatus?.state}` : "Restore in progress"}
              </StatusDot>
              <span className="font-mono text-xs text-fg">{restoreStatus?.percent == null ? "Checking status…" : `${percent}%`}</span>
            </div>
            <ProgressBar percent={percent} ariaLabel="Database restore progress" ariaText={restoreStatus?.message || "Checking restore status"} label={restoreStatus?.message || "Reconnecting to restore status…"} live />
            {restoreStatus?.state === "complete" && restoreStatus.result && (
              <p className="text-xs text-accent-green">
                Restored {restoreStatus.result.table_count} tables; {restoreStatus.result.model_restored ? "the ML model was restored" : "no ML model was included"}. Safety backup: {restoreStatus.result.pre_restore_backup || "not needed"}.
              </p>
            )}
            {finished && <Button size="sm" variant="ghost" icon={X} onClick={onDismiss} className="justify-self-start">Dismiss restore status</Button>}
          </div>
        )}

        <div className="grid gap-3">
          <h3 className="text-xs font-semibold tracking-[.1em] text-fg-muted uppercase">Staged packages</h3>
          {stagedQuery.isLoading ? <Skeleton className="h-24" /> : staged.length === 0 ? <p className="text-xs text-fg-muted">No staged restore packages.</p> : staged.map(item => {
            const state: PreparationState = item.preparation_state || "ready";
            const label = state === "queued" ? "Queued for migration" : state === "preparing" ? `Migrator preparing${item.preparation_percent == null ? "" : ` · ${item.preparation_percent}%`}` : state === "error" ? "Preparation failed" : "Ready to restore";
            return (
              <div key={item.stage_id} className="grid gap-3 rounded-sm border border-line p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs text-fg">{item.stage_id} · {formatBackupBytes(item.size_bytes)}</span>
                  <Badge tone={STATE_TONES[state]}>{label}</Badge>
                </div>
                {(item.preparation_error || item.preparation_message) && (
                  <p role={state === "error" ? "alert" : "status"} className={cx("text-xs", state === "error" ? "text-accent-red" : "text-fg-secondary")}>{item.preparation_error || item.preparation_message}</p>
                )}
                <p className="text-[11px] text-fg-muted">Restoring creates an encrypted pre-restore backup, installs the prepared database, removes this package on success, and resumes services. You will need to sign in again.</p>
                <div className="flex flex-wrap gap-2">
                  <ConfirmButton icon={Database} disabled={state !== "ready" || Boolean(restoreId)} loading={starting}
                    confirmTitle="Restore this backup?" confirmLabel="Restore now" requireText={item.stage_id}
                    confirmDescription="Database writers pause while the database is replaced, and every restored session is revoked."
                    onConfirm={() => onRestore(item.stage_id)}>{state === "ready" ? "Restore now" : label}</ConfirmButton>
                  <Button variant="ghost" icon={Trash2} className="text-accent-red" disabled={removeStage.isPending || state === "preparing" || Boolean(restoreId)}
                    onClick={() => removeStage.mutate(item.stage_id)}>Remove staged file</Button>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </Panel>
  );
}

function ProgressBar({ percent, label, ariaLabel, ariaText, live = false }: { percent: number; label: string; ariaLabel: string; ariaText?: string; live?: boolean }) {
  return (
    <div className="grid gap-1.5">
      <div role="progressbar" aria-label={ariaLabel} aria-valuemin={0} aria-valuemax={100} aria-valuenow={percent} aria-valuetext={ariaText}
        className="h-2 overflow-hidden rounded-full border border-line bg-field">
        <div className="h-full bg-accent-yellow transition-[width] duration-300" style={{ width: `${percent}%` }} />
      </div>
      <p role="status" aria-live={live ? "polite" : undefined} className="text-[11px] text-fg-secondary">{label}</p>
    </div>
  );
}

/** Upload a backup package for staging, reporting progress and logging diagnostics for slow or failed uploads. */
async function uploadBackup(file: File, onProgress: (percent: number) => void) {
  const formData = new FormData();
  formData.append("file", file);
  const uploadId = globalThis.crypto?.randomUUID?.() ?? `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
  const startedAt = performance.now();
  let lastLoaded = 0;
  let lastTotal: number | null = null;
  let lastPercent = -1;
  let lastLoggedAt = startedAt;
  let lastLoggedPercent = -5;
  onProgress(0);
  console.info("[backup-upload] started", { uploadId, fileBytes: file.size });
  try {
    const response = await api.post<{ stage_id?: string; size_bytes?: number; preparation_state?: string }>("/admin/backups/staged", formData, {
      headers: { "X-Backup-Upload-Id": uploadId },
      onUploadProgress: event => {
        const now = performance.now();
        const total = event.total ?? null;
        const percent = Math.round((event.loaded / (total || file.size)) * 100);
        if (event.loaded < lastLoaded || (lastPercent >= 0 && percent < lastPercent)) {
          console.warn("[backup-upload] progress regressed", { uploadId, previousLoadedBytes: lastLoaded, loadedBytes: event.loaded, previousTotalBytes: lastTotal, totalBytes: total, previousPercent: lastPercent, percent, elapsedMs: Math.round(now - startedAt) });
        }
        if (percent >= 100 && lastPercent < 100) {
          console.info("[backup-upload] request body sent; waiting for server preparation", { uploadId, loadedBytes: event.loaded, totalBytes: total, fileBytes: file.size, elapsedMs: Math.round(now - startedAt) });
        }
        if (percent - lastLoggedPercent >= 5 || now - lastLoggedAt >= 5000) {
          console.info("[backup-upload] progress", { uploadId, loadedBytes: event.loaded, totalBytes: total, fileBytes: file.size, percent, elapsedMs: Math.round(now - startedAt) });
          lastLoggedAt = now;
          lastLoggedPercent = percent;
        }
        lastLoaded = event.loaded;
        lastTotal = total;
        lastPercent = percent;
        onProgress(percent);
      },
    });
    console.info("[backup-upload] request completed", { uploadId, stageId: response.data?.stage_id, stagedBytes: response.data?.size_bytes, elapsedMs: Math.round(performance.now() - startedAt) });
    return response.data;
  } catch (error) {
    console.error("[backup-upload] request failed", {
      uploadId, loadedBytes: lastLoaded, totalBytes: lastTotal, fileBytes: file.size, percent: lastPercent, elapsedMs: Math.round(performance.now() - startedAt),
      status: axios.isAxiosError(error) ? error.response?.status : undefined,
      message: (error as Error).message,
      detail: axios.isAxiosError(error) && typeof error.response?.data?.detail === "string" ? error.response.data.detail.slice(0, 300) : undefined,
    });
    throw error;
  }
}

function LegacyTools() {
  const queryClient = useQueryClient();
  const legacyQuery = useQuery({ queryKey: ["admin-backup"], queryFn: () => api.get("/admin/backup").then(r => r.data as unknown) });
  const today = () => new Date().toISOString().slice(0, 10);
  const afterImport = (title: string) => (data: ImportCounts) => {
    toast({ tone: "success", title, message: countSummary(data) || undefined });
    queryClient.invalidateQueries();
  };
  const readJson = async (file: File): Promise<unknown> => JSON.parse(await file.text());

  const restoreJson = useMutation({ mutationFn: async (file: File) => api.post("/admin/restore", await readJson(file)).then(r => r.data as ImportCounts), onSuccess: afterImport("Legacy restore completed"), onError: failed("Legacy restore failed") });
  const importJson = useMutation({ mutationFn: async (file: File) => api.post("/admin/import-all", await readJson(file)).then(r => r.data as ImportCounts), onSuccess: afterImport("Legacy full import completed"), onError: failed("Legacy import failed") });
  const importDb = useMutation({
    mutationFn: (file: File) => { const form = new FormData(); form.append("file", file); return api.post("/admin/upload-db", form).then(r => r.data as ImportCounts); },
    onSuccess: afterImport("Legacy database import completed"),
    onError: failed("Legacy database import failed"),
  });
  const exportAll = async () => {
    try {
      const { data } = await api.get("/admin/export-all");
      saveJson(data, `noc_legacy_model_export_${today()}.json`);
    } catch (error) {
      failed("Export failed")(error);
    }
  };

  return (
    <details className="group border border-line bg-card">
      <summary className="flex items-center justify-between gap-3 px-5 py-4 text-sm font-semibold text-fg select-none">
        <span>Legacy partial data migration tools</span>
        <span className="text-[11px] font-normal text-fg-muted group-open:hidden">Show</span>
      </summary>
      <div className="grid gap-5 border-t border-line px-5 py-4">
        <Notice tone="warning">These older JSON and <code className="font-mono">.db</code> tools are partial imports and exports, not encrypted disaster-recovery backups. Prefer the full encrypted snapshots above.</Notice>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" icon={Download} disabled={legacyQuery.isLoading || !legacyQuery.data} onClick={() => saveJson(legacyQuery.data, `noc_legacy_backup_${today()}.json`)}>Download legacy 4-collection JSON</Button>
          <Button size="sm" icon={Download} onClick={exportAll}>Download legacy model export JSON</Button>
        </div>
        <div className="grid gap-4 lg:grid-cols-3">
          <LegacyImport title="Restore legacy JSON (4 collections)" accept=".json" icon={Upload} label="Restore legacy JSON" mutation={restoreJson} />
          <LegacyImport title="Import legacy model export JSON" accept=".json" icon={FileJson} label="Import legacy JSON" mutation={importJson} />
          <LegacyImport title="Import rows from a .db file" accept=".db" icon={Database} label="Import legacy .db rows" mutation={importDb} danger />
        </div>
      </div>
    </details>
  );
}

function LegacyImport({ title, accept, icon, label, mutation, danger = false }: {
  title: string; accept: string; icon: typeof Upload; label: string; danger?: boolean;
  mutation: { mutate: (file: File) => void; isPending: boolean };
}) {
  const [file, setFile] = useState<File | null>(null);
  return (
    <div className="grid content-start gap-3 rounded-sm border border-line p-4">
      <Field label={title}><FileInput accept={accept} onChange={e => setFile(e.target.files?.[0] || null)} /></Field>
      <ConfirmButton size="sm" variant={danger ? "danger" : "secondary"} icon={icon} disabled={!file} loading={mutation.isPending} className="justify-self-start"
        confirmTitle={`${label}?`} confirmDescription="Imported rows change the live database. Create a full backup first if you may need to undo this." confirmLabel={label}
        onConfirm={() => file && mutation.mutate(file)}>{label}</ConfirmButton>
    </div>
  );
}
