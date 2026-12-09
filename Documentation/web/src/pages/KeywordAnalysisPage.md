# Page: Keyword Analysis

**Source:** [`web/src/pages/KeywordAnalysisPage.tsx`](../../../../web/src/pages/KeywordAnalysisPage.tsx) and [`web/src/pages/keyword-analysis/`](../../../../web/src/pages/keyword-analysis/)
**Route:** `#/keyword-analysis`
**Permission:** `Keyword Analysis` (page); `Action: Trigger AI Functions` (recategorize)

The page explains how the scoring keywords and article categories perform. It reads persisted analytics from `/keyword-analysis/*` and never re-scores in the browser.

## Frame

`PageShell` with URL-backed tabs (`?tab=<id>`) from `KEYWORD_ANALYSIS_TABS` in `utils/pageTabs.ts`; each route/tab entry is recorded by the shell audit. On Overview, Categories, and Timeline the tab row also carries the date range (24 hours, 3 or 7 days, or all stored articles; default 7 days, matching the 7-day article retention), sent as `days`. Keyword match counts and the cross-reference matrix always cover all stored articles (articles scoring under 50 are kept 3 days, others 7 days, pinned longer), so the range is hidden there. Each tab fetches only its own queries (`keyword-analysis/keywordAnalysis.ts`); range changes keep the previous result visible while the next loads.

| Tab id | Label | Component | Endpoints |
|---|---|---|---|
| `overview` | Overview | `OverviewTab.tsx` | `/overview` (60 s), `/score-distribution` (`days`, `bucket_size=10`), `/category-distribution` (`days`), `/keyword-stats` (top 10 by matches) |
| `keywords` | Keywords | `KeywordsTab.tsx` | `/keyword-stats` (`sort_by`, `order`, `search`, `limit=500`) |
| `categories` | Categories | `CategoriesTab.tsx` | `/category-distribution`, `/category-details` (`category`, `days`), `POST /recategorize` |
| `timeline` | Timeline | `TimelineTab.tsx` | `/timeline` (`days`, `keyword`, `interval=day`) |
| `matrix` | Cross-reference | `MatrixTab.tsx` | `/category-keyword-matrix` (`top_n=20`) |

## Tabs

- **Overview:** figures for keywords (with the weight range and average), keywords in use and unused, stored articles, and articles containing a keyword (with their shares); the article score histogram (10-point buckets, one hue, hover shows the count and the bucket's most common category); the top eight categories as a ranked bar list (select one to open it in Categories); and the ten most-matched keywords (select one to open the keyword dialog).
- **Keywords:** every keyword in a table with weight (badge: 70+ high, 40+ medium), matches (stored articles containing it), and contribution (weight × matches). Column headers sort on the server and toggle direction; search is server-side. Selecting a keyword opens the dialog.
- **Keyword dialog** (`KeywordDialog.tsx`): weight and match count, matching articles per day over the last 7 days, and the 30 latest matching articles with score, source, category, and date (`/timeline?keyword=`, `/keyword-articles`).
- **Categories:** categories ranked by article count (with share and average score) beside the selected category (the first by default): its article count and average score, top keywords, top sources, and recent articles. **Recategorize** (`Action: Trigger AI Functions`) confirms first, then recalculates every stored article's category on the server in batches; a toast reports how many of how many changed, and the category, matrix, and score queries refresh.
- **Timeline:** an optional keyword filter; points are UTC days (the weekly option was removed because articles are kept 7 days). Article volume shows all articles and those matching the keyword (or any keyword) on one axis; the match rate and the average score each get their own chart instead of a second y-axis.
- **Cross-reference:** a heatmap of stored articles per category containing each of the 20 most-matched keywords. One hue, light to dark with the count relative to the busiest cell, with the numbers in text ink, a legend, and a per-cell tooltip; the category column stays put while scrolling sideways.

Ranked lists use `BarList.tsx`: a label, a bar scaled to the largest value (one hue on a lighter track), and the figure; selectable lists render buttons with `aria-pressed`.
