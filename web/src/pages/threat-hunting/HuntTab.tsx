import { useState, type FormEvent } from "react";
import { useMutation } from "@tanstack/react-query";
import { Copy, ExternalLink, FileText, Search, Target } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Badge } from "../../components/ui/Badge";
import { EmptyState } from "../../components/ui/Data";
import { Field, Input } from "../../components/ui/Form";
import { MarkdownContent } from "../../components/MarkdownContent";
import api, { getApiErrorMessage } from "../../utils/api";
import { formatShortInChicago } from "../../utils/timezone";
import { scoreTone } from "../../utils/score";
import { toast } from "../../utils/toast";
import { buildDetectionPackage, type HuntArticle } from "./detectionPackage";
import { safeUrl } from "./iocs";

type Result = { target: string; articles: HuntArticle[]; detection: string };

/** Search ingested intelligence for a target and assemble a detection-package template from the matches. */
export function HuntTab() {
  const [target, setTarget] = useState("");
  const [days, setDays] = useState(7);
  const [result, setResult] = useState<Result | null>(null);

  const hunt = useMutation({
    mutationFn: async (term: string) => {
      const { data } = await api.get<HuntArticle[]>("/hunting/search-articles", { params: { target: term, days_back: days } });
      return { target: term, articles: data, detection: buildDetectionPackage(term, data) };
    },
    onSuccess: setResult,
    onError: error => toast({ tone: "danger", title: "Hunt failed", message: getApiErrorMessage(error, "Search failed.") }),
  });

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (target.trim()) hunt.mutate(target.trim());
  };
  const copy = async () => {
    if (!result) return;
    await navigator.clipboard.writeText(result.detection);
    toast({ tone: "success", title: "Detection package copied" });
  };

  return (
    <div className="grid gap-5">
      <Panel title="Deep hunt" description="Search ingested intelligence for an actor, product, or campaign, then build a detection package from the matching reports.">
        <form className="grid max-w-4xl gap-4 md:grid-cols-[minmax(0,1fr)_240px_auto] md:items-end" onSubmit={submit}>
          <Field label="Target" hint="Quote a phrase for an exact match; separate terms with spaces or commas.">
            <div className="relative">
              <Target className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-muted" aria-hidden />
              <Input value={target} onChange={e => setTarget(e.target.value)} placeholder="Volt Typhoon, Ivanti Connect Secure, LockBit 3.0" className="pl-9" required />
            </div>
          </Field>
          <Field label={`History · ${days} day${days === 1 ? "" : "s"}`} hint="1 to 7 days; articles are kept 7 days">
            <input type="range" min={1} max={7} value={days} onChange={e => setDays(Number(e.target.value))} className="h-9 w-full accent-[var(--accent-cyan)]" aria-label="History in days" />
          </Field>
          <Button type="submit" variant="primary" icon={Search} loading={hunt.isPending} disabled={!target.trim()} className="md:mb-[22px]">Hunt</Button>
        </form>
      </Panel>

      {result && (
        <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 xl:grid-cols-[minmax(340px,.75fr)_minmax(0,1.25fr)]">
          <Panel flush title={`Reports matching “${result.target}”`} description={`${result.articles.length} found · up to 30 returned`}>
            {result.articles.length === 0 ? <EmptyState icon={Search} title="No matching reports" description="Try another spelling or fewer terms." /> : (
              <ul className="max-h-[640px] divide-y divide-line overflow-y-auto">
                {result.articles.map((article, index) => {
                  const link = safeUrl(article.link);
                  return (
                    <li key={article.id ?? index} className="flex items-start gap-3 px-5 py-3">
                      {article.score != null && <Badge tone={scoreTone(article.score)} className="mt-0.5 font-mono">{Math.round(article.score)}</Badge>}
                      <div className="min-w-0">
                        {link
                          ? <a href={link} target="_blank" rel="noopener noreferrer" className="inline-flex max-w-full items-start gap-1 text-[13px] font-medium text-fg hover:text-accent-cyan"><span className="line-clamp-2">{article.title || article.source}</span><ExternalLink className="mt-1 size-3 shrink-0 text-fg-muted" aria-hidden /></a>
                          : <p className="text-[13px] font-medium text-fg">{article.title || article.source}</p>}
                        <p className="mt-0.5 text-[11px] text-fg-muted">{[article.source, formatShortInChicago(article.published_date, "")].filter(Boolean).join(" · ")}</p>
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </Panel>
          {result.articles.length > 0 && (
            <Panel title={<span className="inline-flex items-center gap-2"><FileText className="size-4 text-accent-cyan" aria-hidden />Detection package</span>}
              description="Template assembled from the matching reports: review and tune the queries before deploying."
              action={<Button size="sm" variant="ghost" icon={Copy} onClick={copy}>Copy Markdown</Button>}>
              <div className="max-h-[640px] overflow-y-auto text-[13px] leading-6 text-fg-secondary [&_h2]:text-fg [&_h3]:text-fg [&_strong]:text-fg">
                <MarkdownContent content={result.detection} />
              </div>
            </Panel>
          )}
        </div>
      )}
    </div>
  );
}
