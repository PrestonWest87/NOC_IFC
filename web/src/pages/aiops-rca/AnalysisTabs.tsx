import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { MapPin, Play, Radio, TrendingUp, TriangleAlert } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton, Table, Td, Th } from "../../components/ui/Data";
import { MarkdownContent } from "../../components/MarkdownContent";
import api, { getApiErrorMessage } from "../../utils/api";
import type { RcaData } from "./useRcaData";

const INCIDENTS = "Total Incidents (60 Days)";

/**
 * Predictive analytics: 60 days of alert triggers (resolutions excluded) from `/rca/analyze` (flapping nodes, unstable sites, and the AI
 * maintenance forecast). The analysis is the same query the board uses; running it here fetches it on demand.
 */
export function PatternsTab({ data, canAnalyze, run, ran }: { data: RcaData; canAnalyze: boolean; run: () => void; ran: boolean }) {
  const [nodes, hotspots, forecast] = data.analysis.data?.chronic_insights ?? [];
  const loading = data.analysis.isFetching;
  const empty = ran && !loading && !nodes?.length && !hotspots?.length && !forecast;

  return (
    <div className="grid gap-5">
      <Panel title="Predictive analytics & chronic degradation"
        description="Finds degrading hardware and unstable sites from how often they raised alerts in the last 60 days (recoveries are not counted)."
        action={canAnalyze && <Button variant="primary" icon={Play} loading={loading} onClick={run}>{ran ? "Run again" : "Run deep analysis"}</Button>}>
        {!canAnalyze ? <Notice>Running the analysis needs <strong>Action: Run RCA Analysis</strong>.</Notice>
          : data.analysis.isError ? <Notice tone="danger">{getApiErrorMessage(data.analysis.error, "The analysis could not be run.")}</Notice>
          : !ran ? <p className="text-xs text-fg-muted">Run the analysis to load chronic-degradation patterns.</p>
          : empty ? <p className="text-xs text-accent-green">No chronic degradation patterns in the current telemetry window.</p>
          : null}
      </Panel>

      {ran && canAnalyze && (loading && !data.analysis.data ? <Skeleton className="h-64" /> : !empty && (
        <>
          <div className="grid gap-5 xl:grid-cols-2">
            <Panel flush title={<span className="inline-flex items-center gap-2"><TriangleAlert className="size-4 text-fg-muted" aria-hidden />Top offending nodes</span>}
              description="Devices that flap most often">
              {nodes?.length ? (
                <Table minWidth={480}>
                  <thead><tr><Th>Node</Th><Th>Device type</Th><Th>Site</Th><Th className="text-right">Alert triggers · 60 d</Th></tr></thead>
                  <tbody>{nodes.slice(0, 15).map(node => (
                    <tr key={`${node["Node Name"]}-${node.Site}`}>
                      <Td className="font-semibold text-fg">{node["Node Name"]}</Td><Td>{node["Device Type"] ?? "—"}</Td><Td>{node.Site}</Td>
                      <Td className="text-right tabular-nums">{node[INCIDENTS]}</Td>
                    </tr>
                  ))}</tbody>
                </Table>
              ) : <EmptyState title="No offending nodes" />}
            </Panel>
            <Panel flush title={<span className="inline-flex items-center gap-2"><MapPin className="size-4 text-fg-muted" aria-hidden />Infrastructure hotspots</span>}
              description="Sites with chronic instability">
              {hotspots?.length ? (
                <Table minWidth={320}>
                  <thead><tr><Th>Site</Th><Th className="text-right">Alert triggers · 60 d</Th></tr></thead>
                  <tbody>{hotspots.slice(0, 15).map(site => (
                    <tr key={site.Site}><Td className="font-semibold text-fg">{site.Site}</Td><Td className="text-right tabular-nums">{site[INCIDENTS]}</Td></tr>
                  ))}</tbody>
                </Table>
              ) : <EmptyState title="Not enough data for site hotspots" />}
            </Panel>
          </div>
          {forecast && (
            <Panel title={<span className="inline-flex items-center gap-2"><TrendingUp className="size-4 text-fg-muted" aria-hidden />AI predictive maintenance forecast</span>}>
              <div className="text-[13px] leading-6 text-fg-secondary [&_strong]:text-fg"><MarkdownContent content={forecast} /></div>
            </Panel>
          )}
        </>
      ))}
    </div>
  );
}

/**
 * Global correlation: the deterministic multi-domain situation report from `/rca/sitrep`. It needs
 * `Action: Generate Reports` and access to every site type (the server answers 403 otherwise).
 */
export function GlobalTab({ canGenerate }: { canGenerate: boolean }) {
  const [report, setReport] = useState<string | null>(null);
  const sitrep = useMutation({
    mutationFn: () => api.get<{ report: string }>("/rca/sitrep").then(response => response.data.report),
    onSuccess: setReport,
  });

  return (
    <div className="grid gap-5">
      <Panel title="Global correlation engine"
        description="Builds causation across every domain from geospatial math and telemetry overlays, as a situation report."
        action={canGenerate && <Button variant="primary" icon={Radio} loading={sitrep.isPending} onClick={() => sitrep.mutate()}>{report ? "Run again" : "Run global correlation"}</Button>}>
        {!canGenerate ? <Notice>Generating the situation report needs <strong>Action: Generate Reports</strong>.</Notice>
          : sitrep.isError ? <Notice tone="danger">{getApiErrorMessage(sitrep.error, "The situation report could not be generated.")}</Notice>
          : !report && !sitrep.isPending ? <p className="text-xs text-fg-muted">Run the correlation to generate a multi-domain situation report. It needs access to every site type.</p>
          : null}
      </Panel>
      {sitrep.isPending && !report && <Skeleton className="h-64" />}
      {report && (
        <Panel title="Situation report">
          <div className="text-[13px] leading-6 text-fg-secondary [&_strong]:text-fg"><MarkdownContent content={report} /></div>
        </Panel>
      )}
    </div>
  );
}
