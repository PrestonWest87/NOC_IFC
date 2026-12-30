import { createPortal } from "react-dom";
import type { CSSProperties } from "react";
import { MarkdownContent } from "../../components/MarkdownContent";
import { BrandMark } from "../../components/BrandMark";
import { DEFAULT_BRANDING, useBranding } from "../../utils/branding";
import { stripReportEmojis } from "../../utils/reportText";
import { formatDt, p1SiteCount } from "./geo";
import type { ExecutiveForecastReportSnapshot, HazardForecastContext } from "./ForecastOutlook";
import type { RegionalData } from "./useRegionalData";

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
  const nwsCountsAvailable = nwsDistribution.length > 0;
  const warningSites = findCount(nwsDistribution, "WARNING");
  const watchSites = findCount(nwsDistribution, "WATCH");
  const trackedSites = readCount(analytics.total_sites, data.sites.length);
  const atRiskSites = readCount(analytics.at_risk_sites);
  const atRiskPercentage = trackedSites > 0 && atRiskSites <= trackedSites
    ? ` (${(atRiskSites * 100 / trackedSites).toFixed(1)}%)`
    : "";
  const p1Sites = p1SiteCount(data.affectedSites);
  const highestRisk = plainRiskLabel(String(analytics.highest_risk || "Not reported"));
  const p1Forecast = forecast?.metrics.priority_breakdown.find(item => item.priority === "P1");
  const forecastSignals = forecast
    ? forecast.metrics.condition_mentions
      .filter(item => item.count > 0)
      .map(item => `${conditionLabel(item.label)}: ${item.count}`)
      .join("; ") || "No tracked weather terms found in the supplied descriptions."
    : "";
  const generatedAt = formatDt(new Date().toISOString());
  const printStyle = {
    "--report-primary": branding.primary_color,
    "--report-accent": branding.accent_color,
  } as CSSProperties;

  return createPortal(
    <article className="regional-brief-print" style={printStyle} aria-label="Executive weather report">
      <header className="hazard-print-cover">
        <div className="hazard-print-brand">
          <span className="hazard-print-mark" aria-hidden="true">
            <BrandMark branding={branding} variant="dark-background" className="max-h-8 max-w-8 object-contain" />
          </span>
          <div><strong>{branding.organization_name}</strong><span>{branding.department_names.situational_awareness}</span></div>
          {branding.pdf_classification_label && <span className="hazard-print-classification">{branding.pdf_classification_label}</span>}
        </div>
        <div className="hazard-print-title">
          <p>REGIONAL GRID · EXECUTIVE WEATHER</p>
          <h1>Executive Weather Report</h1>
          <span>{forecast ? `Current exposure and forecast for ${forecast.date}` : "Current exposure; no selected-day forecast was supplied"}</span>
        </div>
      </header>

      <div className="hazard-print-metadata">
        <div><span>Prepared</span><strong>{generatedAt}</strong></div>
        <div><span>Reporting scope</span><strong>Facilities in the current Regional Grid selection</strong></div>
        <div><span>Forecast date</span><strong>{forecast?.date ?? "Not supplied"}</strong></div>
      </div>

      <section className="hazard-print-section hazard-print-narrative" aria-label="Executive assessment">
        <div className="hazard-print-markdown"><MarkdownContent content={stripReportEmojis(briefing)} /></div>
      </section>

      <section className="hazard-print-section" aria-label="Current exposure summary">
        <div className="hazard-print-section-heading"><h2>Current exposure at a glance</h2></div>
        <section className="hazard-print-kpis">
          <div><span>Facilities in scope</span><strong>{trackedSites}</strong></div>
          <div><span>With current exposure</span><strong>{atRiskSites}{atRiskPercentage}</strong></div>
          <div><span>Highest-priority facilities exposed</span><strong>{p1Sites}</strong></div>
          <div><span>Under National Weather Service warnings</span><strong>{nwsCountsAvailable ? warningSites : "Not supplied"}</strong></div>
          <div><span>Under National Weather Service watches</span><strong>{nwsCountsAvailable ? watchSites : "Not supplied"}</strong></div>
          <div><span>Highest reported risk</span><strong>{highestRisk}</strong></div>
        </section>
        <p className="hazard-print-caption">
          Current exposure means a mapped overlap. It does not confirm damage, an outage, or a service impact.
        </p>
      </section>

      {forecast ? (
        <section className="hazard-print-section" aria-label={`Forecast summary for ${forecast.date}`}>
          <div className="hazard-print-section-heading"><h2>Forecast for {forecast.date}</h2></div>
          <div className="hazard-print-forecast-summary">
            <div><span>Forecast coverage</span><strong>{forecast.metrics.forecasted_site_count} of {forecast.metrics.site_count} facilities</strong></div>
            <div><span>With a chance of precipitation</span><strong>{forecast.metrics.precipitation_site_count}</strong></div>
            <div><span>Highest-priority forecast coverage</span><strong>{p1Forecast ? `${p1Forecast.forecasted_site_count} of ${p1Forecast.site_count} facilities` : "Not available"}</strong></div>
            <div><span>Average highest precipitation chance</span><strong>{forecast.metrics.average_peak_precipitation === null
              ? "Not available" : `${formatPercent(forecast.metrics.average_peak_precipitation)}`}</strong></div>
            <div className="executive-weather-signals"><span>Weather terms in forecast descriptions</span><strong>{forecastSignals}</strong></div>
          </div>
          <p className="hazard-print-caption">
            Weather terms are keyword counts from National Weather Service descriptions. They are not alerts or measures of severity.
          </p>
          <p className="hazard-print-caption">
            <strong>Regional severe-weather outlook:</strong> {forecast.metrics.spc
              ? describeSpc(forecast.metrics.spc)
              : "Not available for this date."} Outlook areas show broad regional risk, not the chance of impact at an individual facility.
          </p>
        </section>
      ) : (
        <section className="hazard-print-section" aria-label="Selected-day forecast">
          <div className="hazard-print-section-heading"><h2>Selected-day forecast</h2></div>
          <p className="hazard-print-empty">No selected-day forecast data was available when this report was prepared.</p>
        </section>
      )}

      <footer className="hazard-print-footer">
        <strong>How to read this report</strong>
        <p>Current exposure and selected-day forecasts describe different time periods. A zero count or missing data does not establish an all-clear.</p>
        {branding.pdf_footer && <span>{branding.pdf_footer}</span>}
      </footer>
    </article>,
    document.body,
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
  });
}

function findCount(items: DistributionItem[], query: string) {
  return items.find(item => item.label.trim().toUpperCase() === query)?.value ?? 0;
}

function plainRiskLabel(value: string) {
  const normalized = value.trim().toUpperCase();
  const labels: Record<string, string> = {
    HIGH: "High risk",
    MDT: "Moderate risk",
    ENH: "Enhanced risk",
    SLGT: "Slight risk",
    MRGL: "Marginal risk",
    TSTM: "Thunderstorm",
    WARNING: "Warning",
    WATCH: "Watch",
    ADVISORY: "Advisory",
    STATEMENT: "Statement",
    OTHER: "Other or not specified",
    NONE: "Not reported",
    "": "Not reported",
  };
  return labels[normalized] ?? value.trim();
}

function conditionLabel(label: string) {
  const labels: Record<string, string> = {
    "Storm mentions": "Storm-related wording",
    "Rain/flood mentions": "Rain or flooding wording",
    "Snow/ice mentions": "Snow or ice wording",
    "Wind mentions": "Wind-related wording",
    "Heat/cold mentions": "Heat or cold wording",
    "Fire-weather mentions": "Fire-weather wording",
  };
  return labels[label] ?? "Other weather wording";
}

function describeSpc(spc: NonNullable<HazardForecastContext["metrics"]["spc"]>) {
  const categories = spc.categorical
    .filter(item => item.site_count > 0 && item.category !== "None")
    .map(item => `${plainSpcCategory(item.category)}: ${item.site_count}`);
  const hazards = spc.hazards
    .filter(item => item.probability_site_count > 0 || item.significant_hatch_site_count > 0)
    .map(item => {
      const details: string[] = [];
      if (item.probability_site_count > 0) details.push(`${item.probability_site_count} locations in broad risk areas`);
      if (item.maximum_probability !== null) details.push(`highest listed chance ${formatPercent(item.maximum_probability)}`);
      if (item.significant_hatch_site_count > 0) details.push(`${item.significant_hatch_site_count} locations in higher-impact risk areas`);
      return `${plainSpcHazardName(item.name)}: ${details.join(", ")}`;
    });
  const findings = [...categories, ...hazards].join("; ");
  const productStatuses = [spc.categorical_status, ...spc.hazards.map(item => item.status)];
  const problemStatuses = [...new Set([spc.status, ...productStatuses])]
    .filter(status => status === "stale" || status === "partial" || status === "unavailable");
  const statusSummary = problemStatuses.length > 0
    ? problemStatuses.map(plainOutlookStatus).join("; ")
    : "available and current";

  if (findings) return `${findings}. Outlook data are ${statusSummary}.`;
  if (problemStatuses.length === 0) {
    return "No severe-weather outlook areas matched the facilities in this report.";
  }

  const availableProducts = productStatuses.some(status => status === "current" || status === "empty");
  return `No matches were reported${availableProducts ? " in available outlook products" : ""}; some outlook data are ${statusSummary}.`;
}

function plainSpcCategory(category: string) {
  const labels: Record<string, string> = {
    HIGH: "High risk",
    MDT: "Moderate risk",
    ENH: "Enhanced risk",
    SLGT: "Slight risk",
    MRGL: "Marginal risk",
    TSTM: "Thunderstorm area",
  };
  return labels[category] ?? category;
}

function plainSpcHazardName(name: string) {
  return name === "All severe" ? "Combined severe-weather outlook" : name;
}

function plainOutlookStatus(status: string) {
  const labels: Record<string, string> = {
    current: "available and current",
    empty: "available with no matching areas",
    stale: "possibly out of date",
    partial: "incomplete",
    unavailable: "unavailable",
  };
  return labels[status] ?? "unknown";
}

function formatPercent(value: number) {
  return `${Number.isInteger(value) ? value : value.toFixed(1)}%`;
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
