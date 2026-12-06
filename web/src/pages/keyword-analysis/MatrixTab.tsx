import { Grid3x3 } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton } from "../../components/ui/Data";
import { getApiErrorMessage } from "../../utils/api";
import { useCategoryMatrix } from "./keywordAnalysis";

/** Cell fill: one hue, light to dark with the count (sequential), relative to the busiest cell. */
const cellFill = (value: number, max: number) =>
  value > 0 ? `color-mix(in oklab, var(--accent-cyan) ${Math.round(12 + 58 * (value / max))}%, transparent)` : undefined;

/** Heatmap of article counts for the top 20 keywords in each category; numbers stay in text ink, the fill carries magnitude. */
export function MatrixTab() {
  const query = useCategoryMatrix();
  const data = query.data;
  const max = Math.max(1, ...(data?.matrix ?? []).flatMap(row => data!.keywords.map(word => Number(row[word] ?? 0))));

  return (
    <Panel flush title="Keywords by category" description="Stored articles per category containing each of the 20 most-matched keywords">
      {query.isLoading ? <div className="p-5"><Skeleton className="h-96" /></div>
        : query.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(query.error, "The matrix could not be loaded.")}</Notice></div>
        : !data?.matrix.length || !data.keywords.length ? <EmptyState icon={Grid3x3} title="No keyword matches to cross-reference" />
        : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-xs" style={{ minWidth: 220 + data.keywords.length * 64 }}>
                <thead>
                  <tr>
                    <th scope="col" className="sticky left-0 z-10 bg-card px-4 py-2 text-left text-[10px] font-medium tracking-[.08em] text-fg-muted uppercase">Category</th>
                    {data.keywords.map(word => (
                      <th key={word} scope="col" className="h-28 w-16 px-1 pb-2 align-bottom">
                        <span className="mx-auto block w-4 [writing-mode:vertical-rl] rotate-180 truncate text-left text-[11px] font-medium text-fg-secondary" title={word}>{word}</span>
                      </th>
                    ))}
                    <th scope="col" className="px-4 py-2 text-right text-[10px] font-medium tracking-[.08em] text-fg-muted uppercase">Articles</th>
                  </tr>
                </thead>
                <tbody>
                  {data.matrix.map(row => (
                    <tr key={row.category} className="border-t border-line">
                      <th scope="row" className="sticky left-0 z-10 max-w-60 truncate bg-card px-4 py-2 text-left font-medium text-fg" title={row.category}>{row.category}</th>
                      {data.keywords.map(word => {
                        const value = Number(row[word] ?? 0);
                        return (
                          <td key={word} title={`${row.category} · ${word}: ${value} articles`} style={{ background: cellFill(value, max) }}
                            className={value ? "border-2 border-card text-center font-semibold text-fg tabular-nums" : "border-2 border-card text-center text-fg-muted/50"}>
                            {value || "·"}
                          </td>
                        );
                      })}
                      <td className="px-4 py-2 text-right font-semibold text-fg tabular-nums">{row.total.toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="flex items-center gap-2 border-t border-line px-4 py-2.5 text-[11px] text-fg-muted" aria-hidden>
              Fewer
              <span className="h-2 w-28 rounded-full" style={{ background: "linear-gradient(to right, color-mix(in oklab, var(--accent-cyan) 12%, transparent), color-mix(in oklab, var(--accent-cyan) 70%, transparent))" }} />
              More · busiest cell {max.toLocaleString()} articles
            </div>
          </>
        )}
    </Panel>
  );
}
