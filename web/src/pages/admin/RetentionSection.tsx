import { useQuery } from "@tanstack/react-query";
import { SectionHeader } from "../../components/ui/SectionNav";
import { Panel } from "../../components/ui/PageShell";
import { Badge, Notice } from "../../components/ui/Badge";
import { Skeleton, Stat, Table, Td, Th } from "../../components/ui/Data";
import api, { getApiErrorMessage } from "../../utils/api";
import { formatInChicago } from "../../utils/timezone";
import { formatBackupBytes } from "../../utils/bytes";

type LastRun = {
  started_at: string;
  finished_at: string;
  duration_seconds: number;
  status: "completed" | "failed" | "cancelled";
  error: string | null;
  database_bytes_before: number;
  database_bytes_after: number;
  rows_deleted: Record<string, number>;
  rows_deleted_total: number;
};

/** Mirrors SqliteDangerZoneStore.RunDatabaseMaintenanceAsync; update both together. */
const RULES: { group: string; rows: [data: string, rule: string][] }[] = [
  {
    group: "Threat intelligence",
    rows: [
      ["Articles (score below 50)", "Deleted after 3 days unless pinned"],
      ["Articles", "Deleted after 7 days unless pinned"],
      ["Extracted IOCs", "Deleted when their article is deleted"],
      ["CISA KEV items", "Deleted 7 days after being added to the catalog"],
      ["Cloud outages", "Resolved: deleted after 24 hours. Unresolved: deleted after 14 days without an update"],
      ["Elastic events", "Deleted after 72 hours"],
    ],
  },
  {
    group: "Regional and perimeter",
    rows: [
      ["Regional hazards", "Inactive, expired, or cancelled alerts deleted after 48 hours. Active alerts are kept until they expire or are updated"],
      ["Regional outages", "Deleted after 12 hours"],
      ["BGP anomalies", "Deleted after 12 hours"],
      ["Crime incidents", "Deleted after 7 days (also pruned on each crime refresh)"],
    ],
  },
  {
    group: "AIOps",
    rows: [
      ["SolarWinds alerts", "Resolved alerts deleted 7 days after resolution. Unresolved alerts are never deleted"],
      ["Alert trigger counts", "Daily per-node counts deleted after 365 days"],
      ["Timeline events", "Deleted after 7 days"],
    ],
  },
  {
    group: "Dashboards and reports",
    rows: [
      ["Dashboard metric history", "Hourly rows deleted after 7 days"],
      ["Daily Fusion reports", "Deleted after 10 days"],
      ["Daily threat scores", "Deleted after 30 days"],
      ["Internal risk snapshots", "Deleted after 30 days"],
      ["Saved reports", "Deleted after 30 days"],
      ["Shift log entries", "Deleted entries are purged after 30 days. Active entries are kept"],
    ],
  },
  {
    group: "Operational Email",
    rows: [
      ["Messages", "Finished messages deleted after 30 days, unless a newer follow-up links to them. Scheduled and recurring messages are kept"],
      ["Delivery history", "Deleted after 30 days, or with its message"],
      ["Attachments", "Deleted with their message"],
    ],
  },
  {
    group: "Accounts and security",
    rows: [
      ["Account audit events", "Deleted after 30 days"],
      ["Sessions", "Deleted after the 24-hour session lifetime"],
      ["Failed sign-in attempts", "Deleted after 24 hours"],
      ["Password-reset links", "Expired or used links deleted after 30 days"],
      ["Password-reset requests", "Pending requests expire after 30 days. Closed requests deleted after 90 days"],
      ["Email-change requests", "Unverified requests expire with their link. Closed requests deleted after 90 days"],
    ],
  },
  {
    group: "Backups",
    rows: [
      ["Scheduled backups", "Taken Sundays at 00:00 Central. The latest 3 are kept"],
      ["Manual and pre-restore backups", "Kept until an administrator deletes them"],
    ],
  },
];

function formatDuration(seconds: number): string {
  if (seconds < 60) return `${seconds.toFixed(1)} s`;
  const minutes = Math.floor(seconds / 60);
  return `${minutes}m ${Math.round(seconds % 60)}s`;
}

/** Outcome of the latest cleanup, written by the cleanup itself (scheduled or run from the Danger zone). */
function LastRunPanel() {
  const query = useQuery({
    queryKey: ["admin-maintenance-last-run"],
    queryFn: () => api.get<{ last_run: LastRun | null }>("/admin/maintenance/last-run").then(r => r.data.last_run),
    refetchInterval: 60_000,
  });
  const run = query.data;
  const tables = run ? Object.entries(run.rows_deleted).sort(([, a], [, b]) => b - a) : [];
  const tone = run?.status === "completed" ? "success" : run?.status === "failed" ? "danger" : "warning";
  return (
    <Panel title="Last cleanup" action={run && <Badge tone={tone}>{run.status}</Badge>}>
      {query.isLoading ? <Skeleton className="h-14" />
        : query.isError ? <Notice tone="danger">{getApiErrorMessage(query.error)}</Notice>
        : !run ? <p className="text-xs text-fg-muted">No cleanup has run yet. The first one runs within the hour.</p>
        : (
          <div className="grid gap-4">
            <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
              <Stat label="Started" value={formatInChicago(run.started_at, { dateStyle: "medium", timeStyle: "short", timeZone: "America/Chicago" })} hint="Central time" />
              <Stat label="Duration" value={formatDuration(run.duration_seconds)} />
              <Stat label="Rows deleted" value={run.rows_deleted_total.toLocaleString()} hint={`${tables.length} table${tables.length === 1 ? "" : "s"}`} />
              <Stat label="Database size" value={formatBackupBytes(run.database_bytes_after)} hint={`${formatBackupBytes(run.database_bytes_before)} before`} />
            </div>
            {run.error && <Notice tone="danger">{run.error}</Notice>}
            {tables.length > 0 && (
              <Table minWidth={360} compact>
                <thead><tr><Th>Table</Th><Th className="text-right">Rows deleted</Th></tr></thead>
                <tbody>
                  {tables.map(([table, count]) => (
                    <tr key={table}><Td className="font-mono text-[11px] text-fg">{table}</Td><Td className="text-right tabular-nums">{count.toLocaleString()}</Td></tr>
                  ))}
                </tbody>
              </Table>
            )}
          </div>
        )}
    </Panel>
  );
}

/** Read-only summary of the automatic retention rules. */
export function RetentionSection() {
  return (
    <div className="grid gap-5">
      <SectionHeader
        title="Retention policies"
        description="How long data is kept before it is deleted automatically. The cleanup runs every hour and cannot be changed here. Users, roles, sites, contacts, settings, and other reference data are never deleted automatically."
      />
      <LastRunPanel />
      {RULES.map(({ group, rows }) => (
        <Panel flush key={group} title={group}>
          <Table minWidth={560}>
            <thead><tr><Th className="w-1/3">Data</Th><Th>Retention</Th></tr></thead>
            <tbody>
              {rows.map(([data, rule]) => <tr key={data}><Td className="text-fg">{data}</Td><Td>{rule}</Td></tr>)}
            </tbody>
          </Table>
        </Panel>
      ))}
    </div>
  );
}
