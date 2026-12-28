import { createPortal } from "react-dom";
import { MarkdownContent } from "../../components/MarkdownContent";
import { formatInChicago } from "../../utils/timezone";
import { StabilityGauge } from "./StabilityGauge";
import { INFRASTRUCTURE_METRICS, stabilityBand, type InfrastructureStabilityResponse } from "./infrastructure";

const fixed = (value: number | null, unit: string) => value === null ? "—" : `${value.toFixed(2)}${unit}`;
const central = (iso: string) => formatInChicago(iso, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZone: "America/Chicago" });

/**
 * Print-only Infrastructure Stability Brief in the Regional Grid report template (`hazard-print-*` styles):
 * cover, gauges, the AI assessment, the 24-hour figures, and daily averages. `printRegionalReport` prints it.
 */
export function InfrastructureBriefPrintDocument({ data, brief, generatedAt }: { data: InfrastructureStabilityResponse; brief: string; generatedAt: string }) {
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
        <div><span>Source</span><strong>SolarWinds “Stability over last 24 Hours”</strong></div>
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
        <div className="hazard-print-section-heading"><span>03</span><h2>Daily averages</h2></div>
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
        <p>Figures are hourly averages from imported SolarWinds reports, so outages shorter than an hour may be averaged out. Stability bands: below 80% Unstable, 80–95% Degraded, 95% and above Stable. The executive assessment is AI-generated from these figures and does not establish causes; verify before acting. Areas or columns without data must not be read as healthy.</p>
        <span>Prepared from Global Dashboards infrastructure data · {prepared} · NOC Intelligence Fusion Center</span>
      </footer>
    </article>,
    document.body,
  );
}
