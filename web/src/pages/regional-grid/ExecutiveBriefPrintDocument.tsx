import { createPortal } from "react-dom";
import type { CSSProperties } from "react";
import { MarkdownContent } from "../../components/MarkdownContent";
import { BrandMark } from "../../components/BrandMark";
import { DEFAULT_BRANDING, useBranding } from "../../utils/branding";
import { stripReportEmojis } from "../../utils/reportText";
import { formatDt, p1SiteCount } from "./geo";
import { ForecastPrintCharts } from "./ForecastPrintCharts";
import type { ExecutiveForecastReportSnapshot, HazardForecastContext } from "./ForecastOutlook";
import type { RegionalData, RegionalSiteForecast } from "./useRegionalData";

type DistributionItem = { label: string; value: number };

export function ExecutiveBriefPrintDocument({ data, briefing, forecastReport }: {
  data: RegionalData;
  briefing: string;
  forecastReport: ExecutiveForecastReportSnapshot | null;
}) {
  const branding = useBranding().data ?? DEFAULT_BRANDING;
  const analytics = asRecord(data.analytics) ?? {};
  const forecast = forecastReport?.context ?? null;
  const nwsDistribution = distributionItems(analytics.nws_distribution, ["NWS Alert", "nws_alert", "label", "name"]);
  const spcDistribution = distributionItems(analytics.spc_distribution, ["SPC Risk", "spc_risk", "label", "name"]);
  const districtDistribution = distributionItems(analytics.district_distribution, ["District", "district", "label", "name"]);
  const warningSites = findCount(nwsDistribution, "WARNING");
  const watchSites = findCount(nwsDistribution, "WATCH");
  const trackedSites = readCount(analytics.total_sites, data.sites.length);
  const atRiskSites = readCount(analytics.at_risk_sites);
  const p1Sites = p1SiteCount(data.affectedSites);
  const highestRisk = String(analytics.highest_risk || "None");
  const generatedAt = formatDt(new Date().toISOString());
  const forecastSites = forecast ? selectedDaySites(forecast) : [];
  const printStyle = {
    "--report-primary": branding.primary_color,
    "--report-accent": branding.accent_color,
  } as CSSProperties;

  return createPortal(
    <article className="regional-brief-print" style={printStyle} aria-label="Executive weather briefing print report">
      <header className="hazard-print-cover">
        <div className="hazard-print-brand">
          <span className="hazard-print-mark" aria-hidden="true">
            <BrandMark branding={branding} className={branding.logo_data_url ? "max-h-8 max-w-8 object-contain" : "size-5"} />
          </span>
          <div><strong>{branding.organization_name}</strong><span>{branding.department_names.situational_awareness}</span></div>
          {branding.pdf_classification_label && <span className="hazard-print-classification">{branding.pdf_classification_label}</span>}
        </div>
        <div className="hazard-print-title">
          <p>REGIONAL GRID · EXECUTIVE WEATHER</p>
          <h1>Executive Weather Brief</h1>
          <span>Current exposure assessment and selected-day forecast outlook</span>
        </div>
      </header>

      <div className="hazard-print-metadata">
        <div><span>Prepared</span><strong>{generatedAt} · America/Chicago</strong></div>
        <div><span>Current site-type scope</span><strong>{forecast ? scopeLabel(forecast) : "Active facility-filter scope"}</strong></div>
        <div><span>Forecast date</span><strong>{forecast?.date ?? "No selected day loaded"}</strong></div>
        <div><span>Forecast scope / freshness</span><strong>{forecast
          ? `${scopeLabel(forecast)} · ${forecast.status} · ${formatDt(forecast.generatedAtUtc)}`
          : "No selected-day forecast snapshot"}</strong></div>
      </div>

      <section className="hazard-print-kpis" aria-label="Executive exposure indicators">
        <div><span>Tracked sites</span><strong>{trackedSites}</strong></div>
        <div><span>Sites at risk</span><strong>{atRiskSites}</strong></div>
        <div><span>P1 sites exposed</span><strong>{p1Sites}</strong></div>
        <div><span>Under warnings</span><strong>{warningSites}</strong></div>
        <div><span>Under watches</span><strong>{watchSites}</strong></div>
        <div><span>Highest current risk</span><strong>{highestRisk}</strong></div>
      </section>

      <section className="hazard-print-section hazard-print-narrative">
        <div className="hazard-print-section-heading"><span>01</span><h2>AI executive weather briefing</h2></div>
        <div className="hazard-print-markdown"><MarkdownContent content={stripReportEmojis(briefing)} /></div>
      </section>

      <section className="hazard-print-section">
        <div className="hazard-print-section-heading"><span>02</span><h2>Current exposure profile</h2></div>
        <div className="hazard-print-chart-grid">
          <DistributionCard title="Sites by NWS alert class" items={nwsDistribution} />
          <DistributionCard title="Sites by SPC risk category" items={spcDistribution} />
          <DistributionCard title="Sites by district" items={districtDistribution} />
        </div>
        <p className="hazard-print-caption">
          Counts reflect the signed-in user’s authorized Regional Grid scope. IFC priority is operational priority, not meteorological severity.
        </p>
      </section>

      {forecast ? (
        <section className="hazard-print-section">
          <div className="hazard-print-section-heading"><span>03</span><h2>Selected-day forecast outlook</h2></div>
          <div className="hazard-print-forecast-summary">
            <div><span>Valid date</span><strong>{forecast.date}</strong></div>
            <div><span>Forecast coverage</span><strong>{forecast.metrics.forecasted_site_count} of {forecast.metrics.site_count} sites</strong></div>
            <div><span>Sites with precipitation chance</span><strong>{forecast.metrics.precipitation_site_count}</strong></div>
            <div><span>SPC outlook</span><strong>{forecast.metrics.spc
              ? `Day ${forecast.metrics.spc.day_index} · ${forecast.metrics.spc.status}`
              : "Not available for this date"}</strong></div>
          </div>
          <p className="hazard-print-caption">
            Scope: {scopeLabel(forecast)}. NWS point forecasts describe expected conditions, not active alerts or site impacts. SPC probabilities are outlook context, not facility-specific odds.
          </p>
          <ForecastPrintCharts metrics={forecast.metrics} />

          {forecastReport?.briefing && (
            <section className="hazard-print-section">
              <div className="hazard-print-section-heading"><span>04</span><h2>Selected-day AI forecast brief</h2></div>
              <div className="hazard-print-markdown"><MarkdownContent content={forecastReport.briefing} /></div>
            </section>
          )}

          <div className="hazard-print-table-heading">
            <h3>Priority-ranked site forecasts</h3>
            <span>{forecastSites.length} of {forecast.sites.length} sites shown</span>
          </div>
          <table className="hazard-print-table">
            <thead><tr><th>Site</th><th>Priority</th><th>Type / district</th><th>Status</th><th>Expected conditions</th></tr></thead>
            <tbody>
              {forecastSites.length > 0
                ? forecastSites.map(site => (
                  <tr key={site.site_id}>
                    <td>{site.site}</td><td>{site.priority}</td><td>{site.siteType} / {site.district}</td>
                    <td>{site.status}</td><td>{site.conditions}</td>
                  </tr>
                ))
                : <tr><td colSpan={5}>No selected-day site forecast details are available.</td></tr>}
            </tbody>
          </table>
          {forecast.sites.length > forecastSites.length && (
            <p className="hazard-print-caption">Site details are priority-ranked and truncated; the forecast charts reflect the full selected scope.</p>
          )}
        </section>
      ) : (
        <section className="hazard-print-section">
          <div className="hazard-print-section-heading"><span>03</span><h2>Selected-day forecast outlook</h2></div>
          <p className="hazard-print-empty">No selected-day forecast snapshot was available when this report was prepared.</p>
        </section>
      )}

      <footer className="hazard-print-footer">
        <strong>Interpretation and data limits</strong>
        <p>NWS point forecasts describe expected weather conditions and do not establish active alerts, facility impacts, outages, or damage.</p>
        <p>SPC outlook probabilities and geometry matches are situational awareness, not facility-specific probabilities. Missing or stale source data is not a zero-risk finding.</p>
        <span>Prepared from the {branding.module_labels.regional_grid} data and generated briefs available in this session.</span>
        {branding.pdf_footer && <span>{branding.pdf_footer}</span>}
      </footer>
    </article>,
    document.body,
  );
}

function DistributionCard({ title, items }: { title: string; items: DistributionItem[] }) {
  const ranked = [...items].sort((left, right) => right.value - left.value || left.label.localeCompare(right.label)).slice(0, 10);
  const maximum = Math.max(1, ...ranked.map(item => item.value));

  return (
    <div className="hazard-print-chart-card">
      <h3>{title}</h3>
      {ranked.length === 0
        ? <p className="hazard-print-empty">No matching records.</p>
        : <div className="hazard-print-bars">
          {ranked.map(item => (
            <div className="hazard-print-bar-row hazard-print-bar-row-wide" key={item.label}>
              <span>{item.label}</span>
              <div className="hazard-print-bar-track"><i style={{ width: `${Math.max(3, item.value / maximum * 100)}%` }} /></div>
              <strong>{item.value}</strong>
            </div>
          ))}
        </div>}
    </div>
  );
}

function distributionItems(value: unknown, labelKeys: string[]): DistributionItem[] {
  const rows = Array.isArray(value)
    ? value
    : asRecord(value)
      ? Object.entries(asRecord(value)!).map(([label, row]) => ({ label, value: row }))
      : [];
  return rows.map((row, index) => {
    const record = asRecord(row) ?? {};
    const label = labelKeys
      .map(key => record[key])
      .find(candidate => candidate !== null && candidate !== undefined && String(candidate).trim() !== "");
    const countValue = record.count ?? record.Count ?? record.value ?? record.Value;
    return {
      label: String(label ?? `Category ${index + 1}`),
      value: readCount(countValue),
    };
  }).filter(item => item.value > 0);
}

function selectedDaySites(context: HazardForecastContext) {
  return context.sites.map((site: RegionalSiteForecast) => {
    const periods = (site.forecast_periods ?? []).filter(period => period.start_time?.slice(0, 10) === context.date);
    const conditions = [...new Set(periods
      .map(period => String(period.detailed_forecast || period.short_forecast || "").replace(/\s+/g, " ").trim())
      .filter(Boolean))].join(" · ").slice(0, 600);
    return {
      site_id: site.site_id,
      site: site.site || `Site ${site.site_id}`,
      priority: site.priority || "Unknown",
      siteType: site.site_type || "Unspecified",
      district: site.district || "Unknown",
      status: periods.length > 0 ? site.status : site.status === "ok" ? "no_periods" : site.status,
      conditions: conditions || "No period detail available.",
      priorityRank: priorityRank(site.priority),
    };
  })
    .sort((left, right) => left.priorityRank - right.priorityRank || left.site.localeCompare(right.site))
    .slice(0, 25);
}

function findCount(items: DistributionItem[], query: string) {
  return items.find(item => item.label.trim().toUpperCase() === query)?.value ?? 0;
}

function scopeLabel(context: HazardForecastContext) {
  return context.siteTypes.length > 0 ? context.siteTypes.join(", ") : "All authorized site types";
}

function priorityRank(value: unknown) {
  const match = String(value ?? "").match(/\d+/);
  return match ? Number(match[0]) : 99;
}

function readCount(value: unknown, fallback = 0) {
  const nested = asRecord(value);
  const numeric = Number(nested ? nested.count ?? nested.Count ?? nested.value ?? nested.Value : value);
  return Number.isInteger(numeric) && numeric >= 0 && numeric <= 100_000 ? numeric : fallback;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}
