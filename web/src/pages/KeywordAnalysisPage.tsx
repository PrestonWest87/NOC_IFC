import { useState } from "react";
import { PageShell, type PageTab } from "../components/ui/PageShell";
import { SegmentedControl } from "../components/ui/Data";
import { useTabParam } from "../hooks/useTabParam";
import { useAuth } from "../utils/AuthContext";
import { hasActionPermission } from "../utils/permissions";
import { CategoriesTab } from "./keyword-analysis/CategoriesTab";
import { KeywordDialog } from "./keyword-analysis/KeywordDialog";
import { KeywordsTab } from "./keyword-analysis/KeywordsTab";
import { MatrixTab } from "./keyword-analysis/MatrixTab";
import { OverviewTab } from "./keyword-analysis/OverviewTab";
import { TimelineTab } from "./keyword-analysis/TimelineTab";
import { RANGES, type KeywordStat, type RangeId } from "./keyword-analysis/keywordAnalysis";

type TabId = "overview" | "keywords" | "categories" | "timeline" | "matrix";

const TABS: PageTab<TabId>[] = [
  { id: "overview", label: "Overview" },
  { id: "keywords", label: "Keywords" },
  { id: "categories", label: "Categories" },
  { id: "timeline", label: "Timeline" },
  { id: "matrix", label: "Cross-reference" },
];
/** Tabs whose figures follow the date range; keyword matches and the matrix cover all stored articles. */
const RANGED = new Set<TabId>(["overview", "categories", "timeline"]);

/** Keyword Analysis: how the scoring keywords and article categories perform across stored articles. */
export function KeywordAnalysisPage() {
  const { user } = useAuth();
  const [tab, setTab] = useTabParam(TABS);
  const [range, setRange] = useState<RangeId>("30");
  const [category, setCategory] = useState<string | null>(null);
  const [keyword, setKeyword] = useState<{ word: string; stat?: KeywordStat } | null>(null);
  const days = Number(range);
  const openCategory = (name: string) => { setCategory(name); setTab("categories"); };

  return (
    <PageShell title="Keyword Analysis" tabs={TABS} activeTab={tab} onTabChange={setTab}
      actions={RANGED.has(tab) && <SegmentedControl label="Date range" options={RANGES} value={range} onChange={setRange} />}>
      {tab === "overview" && <OverviewTab days={days} onOpenCategory={openCategory} onOpenKeyword={word => setKeyword({ word })} />}
      {tab === "keywords" && <KeywordsTab onOpenKeyword={stat => setKeyword({ word: stat.word, stat })} />}
      {tab === "categories" && <CategoriesTab days={days} selected={category} onSelect={setCategory} canRecategorize={hasActionPermission(user, "Action: Trigger AI Functions")} />}
      {tab === "timeline" && <TimelineTab days={days} />}
      {tab === "matrix" && <MatrixTab />}
      <KeywordDialog word={keyword?.word ?? null} stat={keyword?.stat} onClose={() => setKeyword(null)} />
    </PageShell>
  );
}
