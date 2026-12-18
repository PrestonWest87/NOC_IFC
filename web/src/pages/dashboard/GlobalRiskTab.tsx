import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Globe2, Info, Server, TrendingUp } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { RiskBadge } from "../../components/ui/Badge";
import { EmptyState, Skeleton } from "../../components/ui/Data";
import { Dialog } from "../../components/ui/Dialog";
import { MarkdownContent } from "../../components/MarkdownContent";
import { RISK_LEVELS } from "../../components/ui/tones";
import api from "../../utils/api";
import { chicagoDateString, formatInChicago } from "../../utils/timezone";
import { cx } from "../../utils/cx";
import { BriefPanel } from "./BriefPanel";
import type { Briefs } from "./briefs";
import { TrendChart } from "./TrendChart";
import { asRiskLevel, RISK_BAR, RISK_FILL, RISK_INFO, RISK_TEXT } from "./risk";

type Crime = { fbi_category?: string; category?: string; raw_title?: string; distance_miles?: number; timestamp?: string };
type CisAssessment = { score?: number | null; level?: string | null; status?: string };
type ExecutiveIntel = {
  unified_risk?: string | null;
  timestamp?: string;
  current_cyber_pts?: number | null;
  cyber_score?: string | null;
  current_phys_pts?: number | null;
  physical_score?: string | null;
  physical_brief?: string;
  cyber_brief?: string;
  recent_crimes?: Crime[];
  evidence_log?: string[];
  cyber_assessment?: CisAssessment;
  physical_assessment?: CisAssessment;
  overall_assessment?: CisAssessment;
};
const SEVERITY_HINT = "CIS severity on a −8 to +8 scale; 0 sits in the middle of Elevated (YELLOW)";
const signed = (value?: number | null) => value == null ? "—" : value > 0 ? `+${value}` : value < 0 ? `−${-value}` : "0";

type TrendPoint = { record_date?: string; cyber_points?: number; physical_points?: number };

/** CIS-scored global posture: unified level, 14-day trend, physical and cyber detail, and the global threat brief. */
export function GlobalRiskTab({ briefs, canGenerate, canBroadcast }: { briefs?: Briefs; canGenerate: boolean; canBroadcast: boolean }) {
  const intelQuery = useQuery({ queryKey: ["executive-intel"], queryFn: () => api.get<ExecutiveIntel>("/dashboard/executive-intel").then(r => r.data), refetchInterval: 60000 });
  const trendQuery = useQuery({ queryKey: ["threat-trends"], queryFn: () => api.get<TrendPoint[]>("/dashboard/threat-trends", { params: { days: 14 } }).then(r => r.data), refetchInterval: 120000 });
  const [legendOpen, setLegendOpen] = useState(false);
  const intel = intelQuery.data;
  const cyber = intel?.cyber_assessment;
  const physical = intel?.physical_assessment;
  const overall = intel?.overall_assessment;
  const unified = asRiskLevel(overall?.level ?? intel?.unified_risk);
  const cyberLevel = asRiskLevel(cyber?.level ?? intel?.cyber_score);
  const physicalLevel = asRiskLevel(physical?.level ?? intel?.physical_score);
  const trend = (trendQuery.data ?? []).map(point => ({
    date: point.record_date ? chicagoDateString(new Date(point.record_date)) : "",
    cyber: point.cyber_points ?? 0,
    physical: point.physical_points ?? 0,
  }));

  return (
    <div className="grid gap-5">
      <section aria-label="Global threat posture" className="flex flex-col gap-4 border-b border-line pb-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex items-center gap-5">
          <div>
            <span className="text-[10px] font-semibold tracking-[.12em] text-fg-muted uppercase">Global threat posture · CIS</span>
            {intelQuery.isLoading ? <Skeleton className="mt-2 h-7 w-40" /> : (
              <div className="mt-1 flex items-baseline gap-2">
                <strong className={cx("text-2xl font-semibold tracking-tight", unified ? RISK_TEXT[unified] : "text-fg")}>{overall?.level ?? intel?.unified_risk ?? "Unknown"}</strong>
                {unified && <span className="text-xs text-fg-secondary">{RISK_INFO[unified].name}</span>}
                {overall?.score != null && <span className="text-xs text-fg-secondary" title={SEVERITY_HINT}>score {signed(overall.score)}</span>}
              </div>
            )}
          </div>
          <span className="hidden h-10 w-px bg-line lg:block" aria-hidden />
          <p className="max-w-md text-xs leading-5 text-fg-secondary">Source status: cyber {cyber?.status ?? "unknown"}, physical {physical?.status ?? "unknown"}. Physical and cyber telemetry are measured against a 14-day baseline.{intel?.timestamp && <> Updated {intel.timestamp}.</>}</p>
        </div>
        <div className="flex items-center gap-4">
          <div className="flex divide-x divide-line text-right">
            <div className="px-4"><span className="block text-[10px] tracking-wide text-fg-muted uppercase">Cyber</span><span className="mt-1 inline-flex items-center gap-2 font-mono text-sm text-fg" title={SEVERITY_HINT}>{signed(cyber?.score ?? intel?.current_cyber_pts)}<RiskBadge level={cyberLevel} /></span></div>
            <div className="pl-4"><span className="block text-[10px] tracking-wide text-fg-muted uppercase">Physical</span><span className="mt-1 inline-flex items-center gap-2 font-mono text-sm text-fg" title={SEVERITY_HINT}>{signed(physical?.score ?? intel?.current_phys_pts)}<RiskBadge level={physicalLevel} /></span></div>
          </div>
          <Button size="sm" variant="ghost" icon={Info} onClick={() => setLegendOpen(true)}>CIS levels</Button>
        </div>
      </section>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1.4fr)_minmax(320px,.8fr)]">
        <Panel title={<span className="inline-flex items-center gap-2"><TrendingUp className="size-4 text-fg-muted" aria-hidden />CIS alert trend</span>} description="Daily cyber and physical points · last 14 days">
          {trendQuery.isLoading ? <Skeleton className="h-64" /> : trend.length === 0
            ? <EmptyState icon={TrendingUp} title="Gathering baseline telemetry" description="The trend populates after the first full day of scoring." />
            : <TrendChart data={trend} xKey="date" series={[{ key: "cyber", name: "Cyber", color: "var(--accent-cyan)" }, { key: "physical", name: "Physical", color: "var(--accent-yellow)", dashed: true }]} />}
        </Panel>
        <Panel title="Signals by domain" description="Current CIS level per domain">
          <div className="grid gap-5 pt-1">
            {[{ label: "Cyber & SCADA", level: cyberLevel }, { label: "Physical & perimeter", level: physicalLevel }, { label: "Unified", level: unified }].map(row => (
              <div key={row.label}>
                <div className="mb-1.5 flex justify-between text-xs"><span className="text-fg">{row.label}</span><span className="text-fg-secondary">{row.level ? `${row.level} · ${RISK_INFO[row.level].name}` : "Unknown"}</span></div>
                <div className="h-1.5 overflow-hidden rounded-full bg-surface-raised">
                  <div className={cx("h-full rounded-full transition-[width] duration-700", row.level ? RISK_BAR[row.level] : "bg-fg-muted")} style={{ width: `${row.level ? RISK_FILL[row.level] : 0}%` }} />
                </div>
              </div>
            ))}
            <div className="flex gap-1 pt-1" aria-hidden>
              {RISK_LEVELS.map(level => <span key={level} className={cx("h-1 flex-1 rounded-full opacity-70", RISK_BAR[level])} />)}
            </div>
          </div>
        </Panel>
      </div>

      {intel && (
        <div className="grid gap-5 xl:grid-cols-2">
          <Panel title={<span className="inline-flex items-center gap-2"><Globe2 className="size-4 text-fg-muted" aria-hidden />Physical & perimeter</span>} description="Within 1 mile of monitored sites" action={<RiskBadge level={physicalLevel} />}>
            <div className="text-[13px] leading-6 text-fg-secondary [&_strong]:text-fg"><MarkdownContent content={intel.physical_brief || ""} /></div>
            {(intel.recent_crimes?.length ?? 0) > 0 && (
              <div className="mt-4 border-t border-line pt-3">
                <h3 className="mb-2 text-[10px] font-semibold tracking-[.12em] text-fg-muted uppercase">Grid-relevant perimeter incidents</h3>
                <ul className="grid gap-2">
                  {intel.recent_crimes!.slice(0, 5).map((crime, index) => (
                    <li key={index} className="text-xs text-fg-secondary">
                      <span className="font-semibold text-fg">{crime.fbi_category || crime.category}</span> · {crime.raw_title}
                      <span className="text-fg-muted"> · {crime.distance_miles?.toFixed(1)} mi · {formatInChicago(crime.timestamp)}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </Panel>
          <Panel title={<span className="inline-flex items-center gap-2"><Server className="size-4 text-fg-muted" aria-hidden />Cyber & SCADA</span>} description="Last 48 hours" action={<RiskBadge level={cyberLevel} />}>
            <div className="text-[13px] leading-6 text-fg-secondary [&_strong]:text-fg"><MarkdownContent content={intel.cyber_brief || ""} /></div>
            {(intel.evidence_log?.length ?? 0) > 0 && (
              <div className="mt-4 border-t border-line pt-3">
                <h3 className="mb-2 text-[10px] font-semibold tracking-[.12em] text-fg-muted uppercase">Evidence log</h3>
                <ul className="divide-y divide-line">{intel.evidence_log!.map((entry, index) => <li key={index} className="py-1.5 text-xs text-fg-secondary"><MarkdownContent content={entry} /></li>)}</ul>
              </div>
            )}
          </Panel>
        </div>
      )}

      <BriefPanel
        kind="global"
        title="Global threat brief"
        description="US critical infrastructure and global threats: APT activity, ransomware, CVEs, weather, and perimeter crime. Generated daily at 2:00 AM Central."
        content={briefs?.global_brief}
        generatedAt={briefs?.global_brief_time}
        canGenerate={canGenerate}
        canBroadcast={canBroadcast}
        broadcastEndpoint="/email/broadcast-global-brief"
        emptyMessage="The background scheduler generates this brief daily. Check back shortly or regenerate it now."
      />

      <Dialog open={legendOpen} onClose={() => setLegendOpen(false)} title="CIS threat levels" description="MS-ISAC / CIS alert levels. Severity = (Criticality + Lethality) − (System + Network countermeasures), from −8 to +8: threat raises it, defenses lower it, so 0 means they balance and reads as Elevated."
        footer={<Button variant="ghost" onClick={() => setLegendOpen(false)}>Close</Button>}>
        <ul className="grid gap-3">
          {RISK_LEVELS.map(level => (
            <li key={level} className="grid grid-cols-[72px_1fr] items-start gap-3">
              <RiskBadge level={level} className="justify-center" />
              <div className="text-xs">
                <p className="font-semibold text-fg">{RISK_INFO[level].name} <span className="font-mono font-normal text-fg-muted">{RISK_INFO[level].range}</span></p>
                <p className="mt-0.5 text-fg-secondary">{RISK_INFO[level].description}</p>
              </div>
            </li>
          ))}
        </ul>
      </Dialog>
    </div>
  );
}
