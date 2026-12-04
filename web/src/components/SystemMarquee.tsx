import { DatabaseBackup, History, type LucideIcon } from "lucide-react";
import { useSystemStatus, type ActiveBackup } from "../hooks/useSystemStatus";
import { useRestoreNotice, type RestoreNotice } from "../hooks/useRestoreNotice";
import { formatTimeInChicago } from "../utils/timezone";
import { cx } from "../utils/cx";

const BACKUP_LABEL: Record<string, string> = { manual: "Manual backup", scheduled: "Scheduled backup", "pre-restore": "Pre-restore safety backup" };

type Band = { tag: string; icon: LucideIcon; lines: string[]; tone: "yellow" | "red"; percent?: number | null; progress?: boolean };

const TONE = {
  yellow: { band: "border-accent-yellow/30 bg-accent-yellow/10 text-accent-yellow", tag: "bg-accent-yellow", bar: "bg-accent-yellow" },
  red: { band: "border-accent-red/35 bg-accent-red/12 text-accent-red", tag: "bg-accent-red", bar: "bg-accent-red" },
};

function backupBand(backup: ActiveBackup): Band {
  const started = backup.started_at ? ` · started ${formatTimeInChicago(backup.started_at)} CT` : "";
  return {
    tag: "Backup", icon: DatabaseBackup, tone: "yellow",
    lines: [`${BACKUP_LABEL[backup.kind] ?? "Database backup"} in progress${started}`, "The platform stays online while the snapshot is written", "Avoid restarting services until the backup completes"],
  };
}

function restoreBand(restore: RestoreNotice): Band {
  const step = restore.message ? `${restore.message}${restore.percent != null ? ` (${restore.percent}%)` : ""}` : null;
  return {
    tag: "Restore", icon: History, tone: "red", percent: restore.percent, progress: true,
    lines: ["Database restore underway — the service may be temporarily unavailable", ...(step ? [step] : []), "Avoid submitting changes until the restore completes"],
  };
}

/**
 * Full-width band above the status bar while a database restore is applied (red, with progress) or a backup is
 * written (amber). A restore takes priority. The band slides in, its stripes drift, and the message scrolls
 * (paused on hover); four copies keep the loop seamless up to ~4K widths.
 */
export function SystemMarquee() {
  const restore = useRestoreNotice();
  const backup = useSystemStatus().data?.backup;
  const band = restore ? restoreBand(restore) : backup ? backupBand(backup) : null;
  if (!band) return null;
  const tone = TONE[band.tone];
  const run = (
    <div className="flex shrink-0 items-center">
      {band.lines.map(line => (
        <span key={line} className="flex items-center gap-3 px-6 whitespace-nowrap">
          <band.icon className="size-3.5 shrink-0" aria-hidden />{line}
        </span>
      ))}
    </div>
  );

  return (
    <div key={band.tag} className={cx("animate-marquee-in relative flex h-8 shrink-0 items-center overflow-hidden border-b text-[11px] font-semibold tracking-wide select-none", tone.band)}>
      <div aria-hidden className="animate-stripes pointer-events-none absolute inset-0 opacity-[.07] [background-image:repeating-linear-gradient(-45deg,currentColor_0_10px,transparent_10px_20px)] [background-size:28.28px_28.28px]" />
      <span role="status" className="sr-only">{band.lines.slice(0, 2).join(". ")}</span>
      <span aria-hidden className={cx("relative z-10 flex h-full shrink-0 items-center gap-2 px-3 text-[10px] tracking-[.14em] text-canvas uppercase", tone.tag)}>
        <span className="relative flex size-1.5">
          <span className="absolute inset-0 animate-ping rounded-full bg-canvas opacity-60" />
          <span className="relative size-1.5 rounded-full bg-canvas" />
        </span>
        {band.tag}
      </span>
      <div aria-hidden className="group relative flex min-w-0 flex-1 overflow-hidden [mask-image:linear-gradient(90deg,transparent,#000_3rem,#000_calc(100%-3rem),transparent)]">
        <div className="animate-marquee flex w-max group-hover:[animation-play-state:paused]">{[0, 1, 2, 3].map(copy => <div key={copy} className="flex shrink-0">{run}</div>)}</div>
      </div>
      {band.progress && (
        <div aria-hidden className="absolute inset-x-0 bottom-0 h-0.5 overflow-hidden">
          {band.percent != null
            ? <div className={cx("h-full transition-[width] duration-700 ease-out", tone.bar)} style={{ width: `${Math.max(2, Math.min(100, band.percent))}%` }} />
            : <div className={cx("animate-progress absolute inset-y-0 w-1/3", tone.bar)} />}
        </div>
      )}
    </div>
  );
}
