import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, Newspaper, Pin, PinOff, Plus, Rss, Tags, Trash2, TrendingUp } from "lucide-react";
import { CsvImportControl } from "../../components/CsvImportControl";
import { SectionHeader } from "../../components/ui/SectionNav";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Field, Input, Textarea } from "../../components/ui/Form";
import { Badge, Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton } from "../../components/ui/Data";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";
import { useAuth } from "../../utils/AuthContext";
import { hasActionPermission, hasPagePermission } from "../../utils/permissions";
import { csvSafe, downloadCsv } from "../../utils/csv";

type Keyword = { id: number; word: string; weight: number };
type Feed = { id: number; name: string; url: string; reliability_tier?: "unknown" | "low" | "medium" | "high" };
type Article = { id: number; title: string; source?: string; score?: number | null; category?: string; is_pinned?: boolean };

const LISTS_KEY = ["admin-lists"];
const ARTICLES_KEY = ["settings-articles"];
const failed = (title: string) => (error: unknown) => toast({ tone: "danger", title, message: getApiErrorMessage(error) });

/** RSS feeds, scoring keywords, and quick pin/boost for recent articles. Viewers see the lists read-only. */
export function RssSection({ canManage }: { canManage: boolean }) {
  const { user } = useAuth();
  // The article list is the Threat Telemetry RSS tab's read; pin and boost each need their own permission.
  const canReadArticles = hasPagePermission(user, "Threat Telemetry") && hasActionPermission(user, "tab.threat-telemetry.rss");
  const canPin = canReadArticles && hasActionPermission(user, "threat.articles.pin");
  const canBoost = canReadArticles && hasActionPermission(user, "threat.articles.boost");
  const canPinOrBoost = canPin || canBoost;
  const listsQuery = useQuery({
    queryKey: LISTS_KEY,
    queryFn: () => api.get<{ keywords?: Keyword[]; feeds?: Feed[] }>("/settings/rss").then(response => response.data),
  });
  const keywords = listsQuery.data?.keywords ?? [];
  const feeds = listsQuery.data?.feeds ?? [];

  return (
    <div className="grid gap-5">
      <SectionHeader title="RSS sources" description="Feeds ingested into Threat Telemetry, with feed reliability recorded separately from confidence in article claims and keyword weights." />
      {!canManage && <Notice>Read-only. Managing RSS feeds and scoring keywords needs <strong>Manage RSS Sources &amp; Keywords</strong>.</Notice>}
      {listsQuery.isError && <Notice tone="danger">{getApiErrorMessage(listsQuery.error, "RSS sources could not be loaded.")}</Notice>}
      <div className="grid gap-5 xl:grid-cols-2">
        <KeywordsPanel keywords={keywords} loading={listsQuery.isLoading} canManage={canManage} />
        <FeedsPanel feeds={feeds} loading={listsQuery.isLoading} canManage={canManage} />
      </div>
      {canPinOrBoost && <RecentArticles canPin={canPin} canBoost={canBoost} />}
    </div>
  );
}

/** Export the list as CSV and import a CSV that adds rows and updates matches (weight by word, name by URL); nothing is deleted. */
function CsvActions({ label, path, filename, headers, rows }: { label: string; path: string; filename: string; headers: string[]; rows: unknown[][] }) {
  const queryClient = useQueryClient();
  const upload = useMutation({
    mutationFn: (csvText: string) => api.post<{ added: number; updated: number }>(path, { csv_text: csvText }).then(response => response.data),
    onSuccess: result => {
      toast({ tone: "success", title: `${label} imported`, message: `${result.added} added, ${result.updated} updated.` });
      queryClient.invalidateQueries({ queryKey: LISTS_KEY });
    },
    onError: failed(`${label} not imported`),
  });
  return (
    <div className="mb-4 flex flex-wrap items-center gap-2">
      <Button size="sm" icon={Download} className="h-9" disabled={!rows.length}
        onClick={() => downloadCsv(filename, headers, rows.map(row => row.map(value => csvSafe(String(value ?? "")))))}>Export CSV</Button>
      <CsvImportControl label={label} mergeOnly pending={upload.isPending} onImport={csvText => upload.mutate(csvText)}
        template={{ filename: filename.replace(".csv", "-template.csv"), headers }}
        onError={message => toast({ tone: "danger", title: "CSV not imported", message })} />
    </div>
  );
}

function KeywordsPanel({ keywords, loading, canManage }: { keywords: Keyword[]; loading: boolean; canManage: boolean }) {
  const queryClient = useQueryClient();
  const [text, setText] = useState("");
  const [editing, setEditing] = useState<{ id: number; weight: string } | null>(null);
  const refresh = () => queryClient.invalidateQueries({ queryKey: LISTS_KEY });

  const bulkAdd = useMutation({
    mutationFn: (raw: string) => api.post("/admin/keywords/bulk", null, { params: { raw_text: raw } }),
    onSuccess: () => { toast({ tone: "success", title: "Keywords added" }); setText(""); refresh(); },
    onError: failed("Keywords not added"),
  });
  const remove = useMutation({ mutationFn: (id: number) => api.delete(`/admin/keywords/${id}`), onSuccess: refresh, onError: failed("Keyword not deleted") });
  const setWeight = useMutation({
    mutationFn: ({ id, weight }: { id: number; weight: number }) => api.patch(`/admin/keywords/${id}`, { weight }),
    onSuccess: () => { refresh(); setEditing(null); },
    onError: failed("Weight not updated"),
  });

  /** Save the weight being edited if it is a whole number from 1 to 100; otherwise warn (Enter) or cancel (blur). */
  const commit = (warn: boolean) => {
    if (!editing) return;
    const weight = Number.parseInt(editing.weight, 10);
    if (Number.isInteger(weight) && weight >= 1 && weight <= 100) setWeight.mutate({ id: editing.id, weight });
    else if (warn) toast({ tone: "warning", title: "Invalid weight", message: "Weight must be a whole number from 1 to 100." });
    else setEditing(null);
  };

  return (
    <Panel title={<span className="inline-flex items-center gap-2"><Tags className="size-4 text-fg-muted" aria-hidden />Keywords</span>}
      description={canManage ? "Select a weight to edit it. CSV import (word, weight) adds words and updates existing weights." : undefined} action={<Badge>{keywords.length}</Badge>}>
      {canManage && <CsvActions label="Keywords" path="/admin/keywords/import" filename="keywords.csv" headers={["word", "weight"]}
        rows={keywords.map(keyword => [keyword.word, keyword.weight])} />}
      {canManage && (
        <div className="mb-4 grid gap-2">
          <Field label="Add keywords" hint='One per line: "word, weight" (weight 1–100).'>
            <Textarea className="min-h-20 font-mono text-xs" placeholder={"critical, 5\nemergency, 4\noutage, 3"} value={text} onChange={e => setText(e.target.value)} />
          </Field>
          <Button size="sm" icon={Plus} disabled={!text.trim()} loading={bulkAdd.isPending} onClick={() => bulkAdd.mutate(text)} className="justify-self-start">Add keywords</Button>
        </div>
      )}
      {loading ? <Skeleton className="h-40" /> : keywords.length === 0 ? <EmptyState title="No keywords configured" /> : (
        <ul className="max-h-72 divide-y divide-line overflow-y-auto border-y border-line">
          {keywords.map(keyword => (
            <li key={keyword.id} className="flex items-center gap-2 py-1.5 pr-1 text-xs">
              <span className="min-w-0 flex-1 truncate text-fg">{keyword.word}</span>
              {editing?.id === keyword.id ? (
                <Input type="number" min={1} max={100} autoFocus aria-label={`Weight for ${keyword.word}`} value={editing.weight} className="h-7 w-16 text-center"
                  onChange={e => setEditing({ id: keyword.id, weight: e.target.value })}
                  onKeyDown={e => { if (e.key === "Enter") commit(true); if (e.key === "Escape") setEditing(null); }}
                  onBlur={() => commit(false)} />
              ) : canManage ? (
                <button type="button" onClick={() => setEditing({ id: keyword.id, weight: String(keyword.weight) })} aria-label={`Edit weight for ${keyword.word}, currently ${keyword.weight}`}
                  className="rounded-sm border border-dashed border-line px-1.5 py-0.5 font-mono text-[11px] text-accent-cyan hover:border-accent-cyan">w:{keyword.weight}</button>
              ) : (
                <span className="font-mono text-[11px] text-fg-muted">w:{keyword.weight}</span>
              )}
              {canManage && <Button variant="ghost" size="icon-sm" icon={Trash2} aria-label={`Delete keyword ${keyword.word}`} tooltip="Delete keyword" onClick={() => remove.mutate(keyword.id)} className="text-accent-red" />}
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

function FeedsPanel({ feeds, loading, canManage }: { feeds: Feed[]; loading: boolean; canManage: boolean }) {
  const queryClient = useQueryClient();
  const [text, setText] = useState("");
  const refresh = () => queryClient.invalidateQueries({ queryKey: LISTS_KEY });

  const bulkAdd = useMutation({
    mutationFn: (raw: string) => api.post("/admin/feeds/bulk", null, { params: { raw_text: raw } }),
    onSuccess: () => { toast({ tone: "success", title: "Feeds added" }); setText(""); refresh(); },
    onError: failed("Feeds not added"),
  });
  const remove = useMutation({ mutationFn: (id: number) => api.delete(`/admin/feeds/${id}`), onSuccess: refresh, onError: failed("Feed not deleted") });
  const setReliability = useMutation({
    mutationFn: ({ id, reliability_tier }: { id: number; reliability_tier: string }) =>
      api.patch(`/admin/feeds/${id}`, { reliability_tier }),
    onSuccess: refresh,
    onError: failed("Feed reliability not updated"),
  });

  return (
    <Panel title={<span className="inline-flex items-center gap-2"><Rss className="size-4 text-fg-muted" aria-hidden />RSS feeds</span>} action={<Badge>{feeds.length}</Badge>}
      description={canManage ? "CSV import supports legacy (url, name) files or the optional reliability_tier column." : undefined}>
      {canManage && <CsvActions label="Feeds" path="/admin/feeds/import" filename="feeds.csv" headers={["url", "name", "reliability_tier"]}
        rows={feeds.map(feed => [feed.url, feed.name, feed.reliability_tier ?? "unknown"])} />}
      {canManage && (
        <div className="mb-4 grid gap-2">
          <Field label="Add feeds" hint='One per line: "URL, Name"; tier is optional.'>
            <Textarea className="min-h-20 font-mono text-xs" placeholder={"https://example.com/rss, Example Feed, high\nhttps://other.com/feed, Other"} value={text} onChange={e => setText(e.target.value)} />
          </Field>
          <Button size="sm" icon={Plus} disabled={!text.trim()} loading={bulkAdd.isPending} onClick={() => bulkAdd.mutate(text)} className="justify-self-start">Add feeds</Button>
        </div>
      )}
      {loading ? <Skeleton className="h-40" /> : feeds.length === 0 ? <EmptyState title="No feeds configured" /> : (
        <ul className="max-h-72 divide-y divide-line overflow-y-auto border-y border-line">
          {feeds.map(feed => (
            <li key={feed.id} className="flex items-center gap-2 py-2 pr-1">
              <div className="min-w-0 flex-1">
                <p className="truncate text-xs font-medium text-fg">{feed.name}</p>
                <p className="truncate font-mono text-[11px] text-fg-muted" title={feed.url}>{feed.url}</p>
              </div>
              {canManage ? (
                <select
                  aria-label={`Reliability tier for ${feed.name}`}
                  className="h-8 rounded-sm border border-line bg-surface px-2 text-xs text-fg"
                  value={feed.reliability_tier ?? "unknown"}
                  disabled={setReliability.isPending}
                  onChange={event => setReliability.mutate({ id: feed.id, reliability_tier: event.target.value })}
                >
                  {["unknown", "low", "medium", "high"].map(tier => <option key={tier} value={tier}>{tier}</option>)}
                </select>
              ) : <Badge tone={feed.reliability_tier === "high" ? "success" : feed.reliability_tier === "low" ? "warning" : "neutral"}>
                {feed.reliability_tier ?? "unknown"}
              </Badge>}
              {canManage && <Button variant="ghost" size="icon-sm" icon={Trash2} aria-label={`Delete feed ${feed.name}`} tooltip="Delete feed" onClick={() => remove.mutate(feed.id)} className="text-accent-red" />}
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

function RecentArticles({ canPin, canBoost }: { canPin: boolean; canBoost: boolean }) {
  const queryClient = useQueryClient();
  const articlesQuery = useQuery({
    queryKey: ARTICLES_KEY,
    queryFn: () => api.get<{ items?: Article[] }>("/threat/articles", { params: { category: "live", page: 1, page_size: 20 } }).then(response => response.data),
    refetchInterval: 60000,
  });
  const refresh = () => queryClient.invalidateQueries({ queryKey: ARTICLES_KEY });
  const togglePin = useMutation({
    mutationFn: (article: Article) => api.post("/dashboard/articles/toggle-pin", null, { params: { article_id: article.id } }),
    onSuccess: (_, article) => { refresh(); toast({ tone: "success", title: article.is_pinned ? "Article unpinned" : "Article pinned" }); },
    onError: failed("Pin not changed"),
  });
  const boost = useMutation({
    mutationFn: (id: number) => api.post("/dashboard/articles/boost-score", null, { params: { article_id: id, amount: 15 } }),
    onSuccess: () => { refresh(); toast({ tone: "success", title: "Score boosted by 15" }); },
    onError: failed("Score not boosted"),
  });
  const articles = articlesQuery.data?.items ?? [];

  return (
    <Panel flush title={<span className="inline-flex items-center gap-2"><Newspaper className="size-4 text-fg-muted" aria-hidden />Recent articles</span>}
      description={[canPin && "Pin an article to bookmark it.", canBoost && "Add 15 to its score to elevate it."].filter(Boolean).join(" ")}>
      {articlesQuery.isLoading ? <div className="p-5"><Skeleton className="h-40" /></div> : articles.length === 0 ? (
        <EmptyState icon={Newspaper} title="No articles loaded" description="Fetch RSS feeds to populate recent articles." />
      ) : (
        <ul className="max-h-[420px] divide-y divide-line overflow-y-auto">
          {articles.map(article => (
            <li key={article.id} className="flex items-start gap-3 px-5 py-2.5">
              <div className="min-w-0 flex-1">
                <p className="truncate text-[13px] font-medium text-fg" title={article.title}>{article.title}</p>
                <p className="mt-0.5 text-[11px] text-fg-muted">{article.source} · Score {article.score ?? "?"} · {article.category}</p>
              </div>
              <div className="flex shrink-0 gap-1">
                {canPin && <Button size="sm" variant={article.is_pinned ? "secondary" : "ghost"} icon={article.is_pinned ? PinOff : Pin} onClick={() => togglePin.mutate(article)}>{article.is_pinned ? "Unpin" : "Pin"}</Button>}
                {canBoost && <Button size="sm" variant="ghost" icon={TrendingUp} onClick={() => boost.mutate(article.id)}>+15</Button>}
              </div>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
