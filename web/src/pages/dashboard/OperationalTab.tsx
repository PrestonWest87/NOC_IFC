import { useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Clock, CloudOff, ExternalLink, Newspaper, Pin, PinOff, RefreshCw, ScanSearch, ShieldAlert, TrendingUp } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Badge, Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton, Stat } from "../../components/ui/Data";
import { Dialog } from "../../components/ui/Dialog";
import type { Tone } from "../../components/ui/tones";
import { MarkdownContent } from "../../components/MarkdownContent";
import api, { getApiErrorMessage } from "../../utils/api";
import { formatInChicago } from "../../utils/timezone";
import { toast } from "../../utils/toast";
import { cx } from "../../utils/cx";
import { scoreTone } from "../../utils/score";
import { BRIEFS_KEY, type Briefs } from "./briefs";
import { safeUrl } from "../threat-hunting/iocs";
import { MetricSparkline } from "./MetricSparkline";
import { activeIncidents, useActiveCloudOutages } from "../threat-telemetry/cloud";
import { markdownPlainText } from "../../utils/markdown";
import { AI_OFF, useIntegrations } from "../../hooks/useSystemStatus";
import { AiOffState } from "../../components/AiOffState";

type Metrics = { rss_count?: number; cve_count?: number; hazard_count?: number; cloud_count?: number };
type MetricKey = keyof Metrics;
/** One hour of `/dashboard/metric-history`: each metric's highest value in that UTC hour. */
type MetricSample = Required<Metrics> & { hour: string };
const HISTORY_HOURS = 168;
type Article = { id: number; title: string; link?: string; source?: string; category?: string; score?: number | null; summary?: string | null; ai_bluf?: string | null; is_pinned?: boolean };
type Cve = { id?: number; cve_id: string; vendor?: string; product?: string; vulnerability_name?: string };
type Hazard = { id: number; severity?: string; title?: string; location?: string };

export type OperationalPermissions = {
  canPin: boolean;
  canBoost: boolean;
  canViewCisa: boolean;
  canViewCloud: boolean;
  canGenerateReports: boolean;
  canRunAudit: boolean;
};

const ARTICLE_KEYS = [["pinned-articles"], ["live-articles"]];

/** Live operational picture: 24-hour counts, the NOC handoff brief, threat feeds, and infrastructure status. */
export function OperationalTab({ briefs, permissions }: { briefs?: Briefs; permissions: OperationalPermissions }) {
  const metrics = useQuery({ queryKey: ["dashboard-metrics"], queryFn: () => api.get<Metrics>("/dashboard/metrics").then(r => r.data), refetchInterval: 30000 });
  const history = useQuery({
    queryKey: ["dashboard-metric-history"],
    queryFn: () => api.get<MetricSample[]>("/dashboard/metric-history", { params: { hours: HISTORY_HOURS } }).then(r => r.data),
    refetchInterval: 300000,
  });
  const m = metrics.data;
  // The 7-day window ends at the last history fetch (every 5 minutes), so it advances without re-rendering on a timer.
  const windowEnd = history.dataUpdatedAt || 0;
  const trend = (key: MetricKey) => (history.data ?? []).map(sample => ({ t: Date.parse(sample.hour), value: sample[key] }));

  return (
    <div className="grid gap-5">
      <section aria-label="Last 24 hours" className="grid grid-cols-2 gap-px border border-line bg-line md:grid-cols-4">
        {([
          { key: "rss_count", label: "High-threat RSS · 24h", icon: Newspaper },
          // Counts KEVs whose remediation due date is still open, not KEVs added in the last 24 hours.
          { key: "cve_count", label: "Active KEVs · due date open", icon: ShieldAlert },
          { key: "hazard_count", label: "Regional hazards · 24h", icon: AlertTriangle },
          { key: "cloud_count", label: "Cloud outages · 24h", icon: CloudOff },
        ] as const).map(item => (
          <div key={item.key} className="grid gap-2 bg-card px-5 pt-4 pb-3">
            <div className="flex items-center justify-between gap-3">
              <Stat label={item.label} value={metrics.isLoading ? "—" : String(m?.[item.key] ?? 0).padStart(2, "0")} />
              <item.icon className="size-5 shrink-0 text-fg-muted" strokeWidth={1.6} aria-hidden />
            </div>
            {history.isSuccess
              ? <MetricSparkline points={trend(item.key)} label={item.label} windowStart={windowEnd - HISTORY_HOURS * 3600_000} windowEnd={windowEnd} />
              : <div className="h-9" aria-hidden />}
          </div>
        ))}
      </section>
      <p className="-mt-3 text-[11px] text-fg-muted">Trendlines show each hour's highest value over the last 7 days.</p>

      <HandoffBrief briefs={briefs} permissions={permissions} />

      <div className="grid gap-5 xl:grid-cols-2">
        <ArticleFeed title="Live feed" description="Top 15 by threat score · refreshes every 15 seconds" queryKey="live-articles" endpoint="/dashboard/live-articles" refreshMs={15000}
          icon={TrendingUp} empty="No live articles." permissions={permissions} />
        <ArticleFeed title="Pinned intel" description="Articles operators pinned for follow-up" queryKey="pinned-articles" endpoint="/dashboard/pinned-articles" refreshMs={30000}
          icon={Pin} empty="No pinned articles." permissions={permissions} />
      </div>

      <div className="grid gap-5 lg:grid-cols-2 2xl:grid-cols-3">
        {permissions.canViewCisa && <KevList />}
        {permissions.canViewCloud && <OutageList />}
        <HazardList />
      </div>
    </div>
  );
}

function HandoffBrief({ briefs, permissions }: { briefs?: Briefs; permissions: OperationalPermissions }) {
  const queryClient = useQueryClient();
  const [audit, setAudit] = useState<string | null>(null);
  const { ai } = useIntegrations();

  const refresh = useMutation({
    mutationFn: () => api.post<{ status?: string; message?: string }>("/dashboard/generate-rolling-summary").then(r => r.data),
    onSuccess: data => {
      if (data.status === "ok") {
        queryClient.invalidateQueries({ queryKey: BRIEFS_KEY });
        toast({ tone: "success", title: "Handoff brief refreshed" });
      } else toast({ tone: "danger", title: "Brief not refreshed", message: data.message || "Generation failed." });
    },
    onError: error => toast({ tone: "danger", title: "Brief not refreshed", message: getApiErrorMessage(error) }),
  });
  const runAudit = useMutation({
    mutationFn: () => api.post<{ status?: string; report?: string; message?: string }>("/rca/sitrep", { action: "security_audit" }).then(r => r.data),
    onSuccess: data => data.status === "ok" ? setAudit(data.report || "No findings.") : toast({ tone: "danger", title: "Security audit failed", message: data.message }),
    onError: error => toast({ tone: "danger", title: "Security audit failed", message: getApiErrorMessage(error) }),
  });

  return (
    <Panel
      title="NOC IFS brief"
      description={<span className="inline-flex items-center gap-1.5"><Clock className="size-3.5" aria-hidden />Shift handoff synthesis · last sync {briefs?.rolling_summary_time ? formatInChicago(briefs.rolling_summary_time) : "not yet"}</span>}
      action={
        <div className="flex flex-wrap justify-end gap-2">
          {permissions.canRunAudit && <Button size="sm" variant="ghost" icon={ScanSearch} loading={runAudit.isPending} disabled={!ai} title={ai ? undefined : AI_OFF} onClick={() => runAudit.mutate()}>Audit stack vs 30-day KEVs</Button>}
          {permissions.canGenerateReports && <Button size="sm" icon={RefreshCw} loading={refresh.isPending} disabled={!ai} title={ai ? undefined : AI_OFF} onClick={() => refresh.mutate()}>Refresh brief</Button>}
        </div>
      }
    >
      {briefs?.rolling_summary ? (
        <div className="max-w-[1100px] text-[13px] leading-6 text-fg-secondary [&_strong]:text-fg"><MarkdownContent content={briefs.rolling_summary} /></div>
      ) : ai ? <p className="text-xs text-fg-muted">The automated NOC handoff brief is initializing.</p> : <AiOffState inline />}
      <Dialog open={audit !== null} onClose={() => setAudit(null)} size="lg" title="Security audit" description="Internal stack cross-referenced against the last 30 days of CISA KEVs."
        footer={<Button variant="ghost" onClick={() => setAudit(null)}>Close</Button>}>
        {audit && <div className="text-[13px] leading-6 text-fg-secondary [&_strong]:text-fg"><MarkdownContent content={audit} /></div>}
      </Dialog>
    </Panel>
  );
}

function ArticleFeed({ title, description, queryKey, endpoint, refreshMs, icon: Icon, empty, permissions }: {
  title: string; description: string; queryKey: string; endpoint: string; refreshMs: number; icon: typeof Pin; empty: string; permissions: OperationalPermissions;
}) {
  const queryClient = useQueryClient();
  const articles = useQuery({ queryKey: [queryKey], queryFn: () => api.get<Article[]>(endpoint).then(r => r.data), refetchInterval: refreshMs });
  const refresh = () => ARTICLE_KEYS.forEach(key => queryClient.invalidateQueries({ queryKey: key }));
  const pin = useMutation({ mutationFn: (article: Article) => api.post("/dashboard/articles/toggle-pin", null, { params: { article_id: article.id } }),
    onSuccess: (_, article) => { refresh(); toast({ tone: "success", title: article.is_pinned ? "Article unpinned" : "Article pinned" }); },
    onError: error => toast({ tone: "danger", title: "Pin not changed", message: getApiErrorMessage(error) }) });
  const boost = useMutation({ mutationFn: (id: number) => api.post("/dashboard/articles/boost-score", null, { params: { article_id: id, amount: 15 } }),
    onSuccess: () => { refresh(); toast({ tone: "success", title: "Score boosted by 15" }); },
    onError: error => toast({ tone: "danger", title: "Score not boosted", message: getApiErrorMessage(error) }) });
  const items = articles.data ?? [];

  return (
    <Panel flush title={<span className="inline-flex items-center gap-2"><Icon className="size-4 text-fg-muted" aria-hidden />{title}</span>} description={description} action={<Badge>{items.length}</Badge>}>
      {articles.isLoading ? <div className="p-5"><Skeleton className="h-48" /></div> : items.length === 0 ? <EmptyState icon={Icon} title={empty} /> : (
        <ul className="max-h-[520px] divide-y divide-line overflow-y-auto">
          {items.map(article => (
            <li key={article.id} className="group px-5 py-3">
              <div className="flex items-start gap-2.5">
                <Badge tone={scoreTone(article.score ?? 0)} className="mt-0.5 font-mono">{(article.score ?? 0).toFixed(0)}</Badge>
                <div className="min-w-0 flex-1">
                  <a href={article.link} target="_blank" rel="noopener noreferrer" className="inline-flex max-w-full items-start gap-1 text-[13px] font-medium text-fg hover:text-accent-cyan">
                    <span className="line-clamp-2">{article.title}</span><ExternalLink className="mt-1 size-3 shrink-0 text-fg-muted" aria-hidden />
                  </a>
                  <p className="mt-0.5 text-[11px] text-fg-muted">{article.source} · {article.category}</p>
                  {article.ai_bluf ? <p className="mt-1 text-xs text-accent-green"><span className="font-semibold">BLUF</span> {markdownPlainText(article.ai_bluf)}</p>
                    : article.summary && <p className="mt-1 line-clamp-2 text-xs text-fg-secondary">{article.summary}</p>}
                </div>
                {(permissions.canPin || permissions.canBoost) && (
                  <div className="flex shrink-0 gap-0.5 opacity-100 transition-opacity lg:opacity-60 lg:group-hover:opacity-100 lg:focus-within:opacity-100">
                    {permissions.canPin && <Button size="icon-sm" variant="ghost" icon={article.is_pinned ? PinOff : Pin} aria-label={article.is_pinned ? `Unpin ${article.title}` : `Pin ${article.title}`}
                      tooltip={article.is_pinned ? "Unpin" : "Pin"} className={cx(article.is_pinned && "text-accent-cyan")} onClick={() => pin.mutate(article)} />}
                    {permissions.canBoost && <Button size="icon-sm" variant="ghost" icon={TrendingUp} aria-label={`Boost score of ${article.title} by 15`} tooltip="Boost score +15" onClick={() => boost.mutate(article.id)} />}
                  </div>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

function StatusList<T>({ title, description, icon: Icon, query, render, clearMessage }: {
  title: string; description: string; icon: typeof Pin; query: { isLoading: boolean; isError: boolean; error: unknown; data?: T[] }; render: (item: T) => ReactNode; clearMessage?: string;
}) {
  const items = query.data ?? [];
  return (
    <Panel flush title={<span className="inline-flex items-center gap-2"><Icon className="size-4 text-fg-muted" aria-hidden />{title}</span>} description={description} action={<Badge tone={items.length ? "warning" : "success"}>{items.length}</Badge>}>
      {query.isLoading ? <div className="p-5"><Skeleton className="h-40" /></div> : query.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(query.error)}</Notice></div>
        : items.length === 0 ? (clearMessage
          ? <p className="flex items-center gap-2 px-5 py-6 text-xs text-accent-green"><CheckCircle2 className="size-4" aria-hidden />{clearMessage}</p>
          : <EmptyState title="Nothing to show" />)
        : <ul className="max-h-[420px] divide-y divide-line overflow-y-auto">{items.map(render)}</ul>}
    </Panel>
  );
}

function KevList() {
  const query = useQuery({ queryKey: ["cves-dash"], queryFn: () => api.get<Cve[]>("/threat/cves", { params: { limit: 15 } }).then(r => r.data), refetchInterval: 300000 });
  return (
    <StatusList title="CISA KEVs" description="Most recent 15 known exploited vulnerabilities" icon={ShieldAlert} query={query}
      render={cve => (
        <li key={cve.cve_id || cve.id} className="px-5 py-2.5">
          <a href={`https://nvd.nist.gov/vuln/detail/${cve.cve_id}`} target="_blank" rel="noopener noreferrer" className="font-mono text-xs font-semibold text-accent-cyan hover:underline">{cve.cve_id}</a>
          <p className="mt-0.5 truncate text-[11px] text-fg-muted">{cve.vendor} {cve.product} · {cve.vulnerability_name}</p>
        </li>
      )} />
  );
}

function OutageList() {
  // Same query and active-incident rule as the Cloud services tab and status bar, so the three agree.
  const outages = useActiveCloudOutages();
  const query = { isLoading: outages.isLoading, isError: outages.isError, error: outages.error, data: outages.data && activeIncidents(outages.data) };
  return (
    <StatusList title="Cloud outages" description="Active provider incidents" icon={CloudOff} query={query} clearMessage="All monitored cloud providers are clear."
      render={outage => (
        <li key={outage.id} className="px-5 py-2.5">
          <p className="text-xs font-semibold text-fg">{outage.provider}</p>
          <p className="mt-0.5 text-[11px] text-fg-muted">
            {outage.title && safeUrl(outage.link) ? <a href={safeUrl(outage.link)!} target="_blank" rel="noopener noreferrer" className="hover:text-fg hover:underline">{outage.title}</a> : outage.title || outage.description}
          </p>
        </li>
      )} />
  );
}

function HazardList() {
  const query = useQuery({ queryKey: ["hazards-dash"], queryFn: () => api.get<Hazard[]>("/dashboard/hazards", { params: { limit: 15 } }).then(r => r.data), refetchInterval: 120000 });
  return (
    <StatusList title="Regional hazards" description="Active weather and geologic hazards" icon={AlertTriangle} query={query} clearMessage="No active regional hazards."
      render={hazard => {
        const severity = (hazard.severity || "").toLowerCase();
        const tone: Tone = severity === "extreme" || severity === "severe" ? "danger" : severity === "moderate" ? "alert" : "neutral";
        return (
          <li key={hazard.id} className="flex items-start gap-2.5 px-5 py-2.5">
            <Badge tone={tone} className="mt-0.5">{hazard.severity || "Unknown"}</Badge>
            <p className="min-w-0 text-xs text-fg-secondary">{hazard.title} <span className="text-fg-muted">({hazard.location})</span></p>
          </li>
        );
      }} />
  );
}
