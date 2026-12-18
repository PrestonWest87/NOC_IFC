import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Brain, ExternalLink, Pin, PinOff, TrendingUp, X } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { Badge, Notice } from "../../components/ui/Badge";
import { Skeleton, Table, Td, Th } from "../../components/ui/Data";
import type { Tone } from "../../components/ui/tones";
import api, { getApiErrorMessage } from "../../utils/api";
import { formatInChicago } from "../../utils/timezone";
import { toast } from "../../utils/toast";
import { scoreTone } from "../../utils/score";
import { TONE_TEXT } from "../../components/ui/tones";
import { cx } from "../../utils/cx";
import { truncate, type Article, type ArticleActions } from "./types";
import { AI_OFF, useIntegrations } from "../../hooks/useSystemStatus";
import { AiOffState } from "../../components/AiOffState";
import { MarkdownContent } from "../../components/MarkdownContent";

type Detail = Article & {
  keywords_with_weights?: { word: string; weight: number }[];
  total_keyword_score?: number;
  iocs?: { indicator_type?: string; indicator_value?: string; context?: string }[];
};

const SCORE_BAR: Record<Tone, string> = {
  neutral: "bg-fg-muted", accent: "bg-accent-cyan", info: "bg-accent-blue", success: "bg-accent-green",
  warning: "bg-accent-yellow", alert: "bg-accent-orange", danger: "bg-accent-red", violet: "bg-accent-purple",
};

function weightTone(weight: number): Tone {
  return weight >= 80 ? "danger" : weight >= 50 ? "warning" : weight >= 25 ? "info" : "neutral";
}

function iocTone(type = ""): Tone {
  return type.includes("IP") ? "danger" : type.includes("DOMAIN") ? "alert" : type.includes("CVE") ? "violet" : "info";
}

/** Query keys refreshed after an article action, here and on the dashboard. */
const ARTICLE_KEYS = [["articles"], ["article-detail"], ["live-articles"], ["pinned-articles"]];

/** Score breakdown, IOCs, content preview, and pin / boost / BLUF actions for one article. */
export function ArticleDetail({ article, actions, onClose }: { article: Article; actions: ArticleActions; onClose?: () => void }) {
  const { ai } = useIntegrations();
  const queryClient = useQueryClient();
  const detailQuery = useQuery({
    queryKey: ["article-detail", article.id],
    queryFn: () => api.get<Detail>(`/threat/articles/${article.id}`).then(r => r.data),
  });
  const refresh = () => ARTICLE_KEYS.forEach(queryKey => queryClient.invalidateQueries({ queryKey }));
  const fail = (title: string) => (error: unknown) => toast({ tone: "danger", title, message: getApiErrorMessage(error) });

  const pin = useMutation({
    mutationFn: () => api.post("/dashboard/articles/toggle-pin", null, { params: { article_id: article.id } }),
    onSuccess: () => { refresh(); toast({ tone: "success", title: article.is_pinned ? "Article unpinned" : "Article pinned" }); },
    onError: fail("Pin not changed"),
  });
  const boost = useMutation({
    mutationFn: () => api.post("/dashboard/articles/boost-score", null, { params: { article_id: article.id, amount: 15 } }),
    onSuccess: () => { refresh(); toast({ tone: "success", title: "Score boosted by 15" }); },
    onError: fail("Score not boosted"),
  });
  const bluf = useMutation({
    mutationFn: () => api.post<{ status?: string; message?: string }>("/dashboard/articles/generate-bluf", null, { params: { article_id: article.id } }).then(r => r.data),
    onSuccess: data => data.status === "ok"
      ? (refresh(), toast({ tone: "success", title: "BLUF generated" }))
      : toast({ tone: "danger", title: "BLUF not generated", message: data.message }),
    onError: fail("BLUF not generated"),
  });

  const detail = detailQuery.data;
  const score = article.score;
  const assessment = detail?.score_assessment ?? article.score_assessment;
  const tone = score == null ? "neutral" : scoreTone(score);
  const content = detail?.full_content || article.summary;

  return (
    // minmax(0,1fr): wide children (the IOC table) scroll inside instead of widening the panel.
    <div className="grid grid-cols-[minmax(0,1fr)] gap-4">
      <div className="flex items-start gap-3">
        <div className="min-w-0 flex-1">
          <h3 className="text-sm leading-snug font-semibold text-fg">{article.title}</h3>
          <p className="mt-1 text-[11px] text-fg-muted">{article.source} · {article.category} · {formatInChicago(article.published_date, undefined, "Unknown date")}</p>
        </div>
        {onClose && <Button size="icon-sm" variant="ghost" icon={X} aria-label="Close article" onClick={onClose} />}
      </div>

      {!article.ai_bluf && actions.canBluf && !ai && <AiOffState inline />}
      {article.ai_bluf && (
        <section aria-label="BLUF" className="rounded-sm border border-accent-green/30 bg-accent-green/8 px-3 py-2 text-xs leading-5 text-fg-secondary">
          <span className="mb-1 block text-[10px] font-semibold tracking-[.12em] text-accent-green uppercase">BLUF</span>
          <MarkdownContent content={article.ai_bluf} />
        </section>
      )}

      <section aria-label="Score breakdown">
        <div className="flex items-center gap-3">
          <span className={cx("font-mono text-2xl font-semibold", TONE_TEXT[tone])}>{score == null ? "—" : Math.round(score)}</span>
          {score != null && <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-surface-raised">
            <div className={cx("h-full rounded-full transition-[width] duration-500", SCORE_BAR[tone])} style={{ width: `${Math.min(100, score)}%` }} />
          </div>}
          {detail?.total_keyword_score != null && <span className="text-[11px] text-fg-muted">Legacy keyword signal {detail.total_keyword_score}</span>}
        </div>
        {assessment && <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px] text-fg-muted">
          <Badge tone={assessment.status === "scored" ? "success" : assessment.status === "uncertain" ? "warning" : "neutral"}>{assessment.status}</Badge>
          <span>Confidence: {assessment.confidence}</span>
          <span>· Source: {assessment.source_quality}</span>
          <span>· Method v{assessment.method_version ?? "—"}</span>
          <span>· Automated {assessment.automated_score ?? "—"}</span>
          <span>· Boost +{assessment.manual_score_boost}</span>
          {assessment.legacy_score != null && <span>· Legacy {assessment.legacy_score}</span>}
          {assessment.priority_band && <Badge tone={score == null ? "neutral" : scoreTone(score)}>{assessment.priority_band}</Badge>}
        </div>}
        {assessment?.factors && assessment.factors.length > 0 ? (
          <ul className="mt-3 divide-y divide-line border-y border-line" aria-label="Score factors">
            {assessment.factors.map((factor, index) => (
              <li key={`${factor.name}-${index}`} className="py-2">
                <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                  <strong className="text-fg">{factor.name.replace(/_/g, " ")}</strong>
                  <Badge tone={factor.effect === "increases" ? "success" : factor.effect === "decreases" ? "warning" : "neutral"}>{factor.effect}</Badge>
                  {factor.value != null && <span className="font-mono text-fg-muted">{Math.round(factor.value)}/100</span>}
                </div>
                <p className="mt-1 text-xs leading-5 text-fg-secondary">{factor.reason}</p>
                {factor.evidence.length > 0 && <p className="mt-1 text-[11px] leading-4 text-fg-muted">Evidence: {factor.evidence.join(" · ")}</p>}
              </li>
            ))}
          </ul>
        ) : <p className="mt-2 text-[11px] text-fg-muted">No new-method score factors are available.</p>}
        {detailQuery.isLoading ? <Skeleton className="mt-3 h-6" /> : (detail?.keywords_with_weights?.length ?? 0) > 0 ? (
          <ul className="mt-3 flex flex-wrap gap-1.5" aria-label="Matched keywords">
            {detail!.keywords_with_weights!.map(keyword => (
              <li key={keyword.word}><Badge tone={weightTone(keyword.weight)} className="normal-case tracking-normal">{keyword.word} · {keyword.weight}</Badge></li>
            ))}
          </ul>
        ) : <p className="mt-2 text-[11px] text-fg-muted">No keywords matched.</p>}
      </section>

      {detailQuery.isError && <Notice tone="danger">{getApiErrorMessage(detailQuery.error, "Article details could not be loaded.")}</Notice>}

      {(detail?.iocs?.length ?? 0) > 0 && (
        <section aria-label="Indicators of compromise">
          <h4 className="mb-2 text-[10px] font-semibold tracking-[.12em] text-fg-muted uppercase">Indicators of compromise · {detail!.iocs!.length}</h4>
          <div className="max-h-64 overflow-y-auto rounded-sm border border-line">
            <Table minWidth={420} compact>
              <thead><tr><Th>Type</Th><Th>Value</Th><Th>Context</Th></tr></thead>
              <tbody>
                {detail!.iocs!.map((ioc, index) => (
                  <tr key={`${ioc.indicator_type}-${ioc.indicator_value}-${index}`}>
                    <Td><Badge tone={iocTone(ioc.indicator_type)}>{ioc.indicator_type}</Badge></Td>
                    <Td className="font-mono text-[11px] break-all text-accent-cyan">{ioc.indicator_value}</Td>
                    <Td className="max-w-[260px] truncate" title={ioc.context}>{ioc.context || "—"}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </div>
        </section>
      )}

      {content && (
        <section aria-label={detail?.full_content ? "Content preview" : "Summary"}>
          <h4 className="mb-2 text-[10px] font-semibold tracking-[.12em] text-fg-muted uppercase">{detail?.full_content ? "Content preview" : "Summary"}</h4>
          <p className="max-h-72 overflow-y-auto text-xs leading-6 whitespace-pre-wrap text-fg-secondary">{truncate(content)}</p>
        </section>
      )}

      <div className="flex flex-wrap gap-2 border-t border-line pt-3">
        {actions.canPin && <Button size="sm" icon={article.is_pinned ? PinOff : Pin} loading={pin.isPending} onClick={() => pin.mutate()}>{article.is_pinned ? "Unpin" : "Pin"}</Button>}
        {actions.canBoost && <Button size="sm" icon={TrendingUp} loading={boost.isPending} onClick={() => boost.mutate()}>Boost +15</Button>}
        {actions.canBluf && !article.ai_bluf && <Button size="sm" icon={Brain} loading={bluf.isPending} disabled={!ai} title={ai ? undefined : AI_OFF} onClick={() => bluf.mutate()}>Generate BLUF</Button>}
        {article.link && (
          <a href={article.link} target="_blank" rel="noopener noreferrer"
            className="inline-flex h-8 items-center gap-1.5 rounded-sm px-2.5 text-xs font-medium text-accent-cyan hover:bg-surface-raised">
            Read article<ExternalLink className="size-3.5" aria-hidden />
          </a>
        )}
      </div>
    </div>
  );
}
