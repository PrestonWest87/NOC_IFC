import { createPortal } from "react-dom";
import { MarkdownContent } from "../../components/MarkdownContent";
import { TONE_TEXT } from "../../components/ui/tones";
import { formatInChicago } from "../../utils/timezone";
import { StabilityGauge } from "./StabilityGauge";
import { CHANGE_RISK_BANDS, INFRASTRUCTURE_METRICS, changeRisk, changeWindow, stabilityBand, type ChangeRequestsResponse, type InfrastructureStabilityResponse } from "./infrastructure";

const fixed = (value: number | null, unit: string) => value === null ? "—" : `${value.toFixed(2)}${unit}`;
const central = (iso: string) => formatInChicago(iso, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZone: "America/Chicago" });

/**
 * Print-only Infrastructure Stability Brief in the Regional Grid report template (`hazard-print-*` styles):
 * cover, gauges, the AI assessment, the 24-hour figures, planned changes, and daily averages. `printRegionalReport` prints it.
 */
export function InfrastructureBriefPrintDocument({ data, changes, brief, generatedAt }: {
  data: InfrastructureStabilityResponse; changes: ChangeRequestsResponse; brief: string; generatedAt: string;
}) {
  const rows = INFRASTRUCTURE_METRICS.map(meta => ({ meta, data: data.metrics.find(metric => metric.id === meta.id) }));
  const reported = rows.filter(row => row.data);
  const latest = reported.map(row => row.data!.latest_at).sort().pop();
  const prepared = formatInChicago(generatedAt, { dateStyle: "medium", timeStyle: "short", timeZone: "America/Chicago" });

  return createPortal(
    <article className="regional-brief-print">
      <header className="hazard-print-cover">
        <div className="hazard-print-brand">
          <span className="hazard-print-mark" aria-hidden="true">IFC</span>
          <div><strong>NOC Intelligence Fusion Center</strong><span>Network Operations</span></div>
          <span className="hazard-print-classification">OPERATIONAL BRIEF</span>
        </div>
        <div className="hazard-print-title">
          <p>GLOBAL DASHBOARDS · INFRASTRUCTURE STABILITY</p>
          <h1>Infrastructure Stability Brief</h1>
          <span>24-hour availability and daily trends from SolarWinds stability reports</span>
        </div>
      </header>

      <div className="hazard-print-metadata">
        <div><span>Prepared</span><strong>{prepared} · America/Chicago</strong></div>
        <div><span>Latest reported hour</span><strong>{latest ? central(latest) : "None"}</strong></div>
        <div><span>Areas reported</span><strong>{reported.length} of {rows.length}</strong></div>
        <div><span>Change calendar</span><strong>{changes.imported_at
          ? `${changes.changes.length} change${changes.changes.length === 1 ? "" : "s"} · imported ${central(changes.imported_at)}`
          : "Not imported"}</strong></div>
      </div>

      <section className="hazard-print-kpis" style={{ gridTemplateColumns: "repeat(4, minmax(0, 1fr))" }} aria-label="24-hour availability">
        {rows.map(({ meta, data: metric }) => (
          <div key={meta.id}>
            {/* Two lines tall so a wrapped name does not push its gauge out of line with the others. */}
            <span style={{ minHeight: "2.9em" }}>{meta.name}</span>
            {metric ? <>
              <StabilityGauge percent={metric.current.availability} name={meta.name} />
              <strong style={{ color: stabilityBand(metric.current.availability).color }}>{metric.current.availability.toFixed(2)}%</strong>
              <span>{stabilityBand(metric.current.availability).label} · 24 hours</span>
            </> : <strong>No data</strong>}
          </div>
        ))}
      </section>

      <section className="hazard-print-section hazard-print-narrative">
        <div className="hazard-print-section-heading"><span>01</span><h2>Executive assessment</h2></div>
        <div className="hazard-print-markdown"><MarkdownContent content={brief} /></div>
      </section>

      <section className="hazard-print-section">
        <div className="hazard-print-section-heading"><span>02</span><h2>Last 24 hours</h2></div>
        <table className="hazard-print-table">
          <thead><tr><th>Area</th><th>Availability</th><th>Level</th><th>Avg response time</th><th>Packet loss</th><th>Percent down</th><th>Through</th></tr></thead>
          <tbody>
            {rows.map(({ meta, data: metric }) => metric ? (
              <tr key={meta.id}>
                <td>{meta.name}</td><td>{fixed(metric.current.availability, "%")}</td><td>{stabilityBand(metric.current.availability).label}</td>
                <td>{fixed(metric.current.response_time_ms, " ms")}</td><td>{fixed(metric.current.packet_loss, "%")}</td>
                <td>{fixed(metric.current.percent_down, "%")}</td><td>{central(metric.latest_at)}</td>
              </tr>
            ) : <tr key={meta.id}><td>{meta.name}</td><td colSpan={6}>No data imported in the last 30 days.</td></tr>)}
          </tbody>
        </table>
        <p className="hazard-print-caption">Averages of the hourly samples in the 24 hours ending at each area’s newest imported hour. A dash means the report table has no such column.</p>
      </section>

      <section className="hazard-print-section">
        <div className="hazard-print-section-heading"><span>03</span><h2>Planned changes</h2></div>
        {!changes.imported_at ? <p className="hazard-print-empty">No Helix change calendar has been imported.</p>
          : changes.changes.length === 0 ? <p className="hazard-print-empty">The imported Helix change calendar has no open change requests (Closed and Cancelled are left out).</p> : <>
            <p className="hazard-print-caption" style={{ marginTop: 0, marginBottom: 7 }}>
              {CHANGE_RISK_BANDS.map(band => `${changes.changes.filter(change => changeRisk(change.risk_level).label === band.label).length} ${band.label}`).join(" · ")} · highest risk first. Windows are in Central time.
            </p>
            <table className="hazard-print-table">
              <thead><tr><th>Display ID</th><th>Summary</th><th>Window</th><th>Status</th><th>Risk</th></tr></thead>
              <tbody>
                {changes.changes.map(change => {
                  const band = changeRisk(change.risk_level);
                  return (
                    <tr key={change.display_id}>
                      <td style={{ whiteSpace: "nowrap" }}>{change.display_id}</td><td>{change.summary}</td>
                      <td style={{ whiteSpace: "nowrap" }}>{changeWindow(change)}</td><td>{change.status}</td>
                      <td className={TONE_TEXT[band.tone]} style={{ whiteSpace: "nowrap", fontWeight: 700 }}>{band.label} · {change.risk_level}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </>}
      </section>

      <section className="hazard-print-section">
        <div className="hazard-print-section-heading"><span>04</span><h2>Daily averages</h2></div>
        <table className="hazard-print-table">
          <thead><tr><th>Area</th><th>Day (Central)</th><th>Availability</th><th>Avg response time</th><th>Packet loss</th><th>Percent down</th></tr></thead>
          <tbody>
            {reported.flatMap(({ meta, data: metric }) => metric!.daily.map(day => (
              <tr key={`${meta.id}-${day.day}`}>
                <td>{meta.name}</td><td>{day.day}</td><td>{fixed(day.values.availability, "%")}</td>
                <td>{fixed(day.values.response_time_ms, " ms")}</td><td>{fixed(day.values.packet_loss, "%")}</td><td>{fixed(day.values.percent_down, "%")}</td>
              </tr>
            )))}
          </tbody>
        </table>
      </section>

      <footer className="hazard-print-footer">
        <strong>Interpretation &amp; limitations</strong>
        <p>Sources: the SolarWinds “Stability over last 24 Hours” report and the Helix change calendar export; likely contributors are drawn from AIOps RCA alerts, Fiber Incident Console incidents, NWS weather alerts, and sent Operational Emails that overlapped the reporting window, with shift logs used only to corroborate those records and not reproduced, limited to what the requester can view. Figures are hourly averages from imported SolarWinds reports, so outages shorter than an hour may be averaged out. Stability bands: below 80% Unstable, 80–95% Degraded, 95% and above Stable. The executive assessment is AI-generated from these figures and does not establish causes; verify before acting. Areas or columns without data must not be read as healthy.</p>
        <span>Prepared from Global Dashboards infrastructure data · {prepared} · NOC Intelligence Fusion Center</span>
      </footer>
    </article>,
    document.body,
  );
}
