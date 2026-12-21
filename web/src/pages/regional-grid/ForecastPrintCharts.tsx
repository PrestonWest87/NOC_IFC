import type { ReactNode } from "react";
import type { ForecastDayMetrics } from "./forecastMetrics";

type BarItem = { label: string; value: number; display?: string };

/** Fixed-layout charts for print; avoids ResponsiveContainer measurements in the hidden print portal. */
export function ForecastPrintCharts({ metrics }: { metrics: ForecastDayMetrics }) {
  const mentions = [...metrics.condition_mentions]
    .filter(item => item.count > 0)
    .sort((left, right) => right.count - left.count || left.label.localeCompare(right.label))
    .slice(0, 8)
    .map(item => ({ label: item.label, value: item.count }));
  const spcCategories = (metrics.spc?.categorical ?? [])
    .filter(item => item.site_count > 0)
    .map(item => ({ label: item.category, value: item.site_count }));
  const spcHazards = metrics.spc?.hazards ?? [];

  return (
    <div className="hazard-print-chart-grid forecast-print-charts">
      <ChartCard title="Forecast coverage by priority">
        <div className="forecast-print-coverage" role="img" aria-label="Forecasted sites compared with tracked sites by priority">
          {metrics.priority_breakdown.map(item => {
            const percentage = item.site_count > 0
              ? Math.min(100, item.forecasted_site_count / item.site_count * 100)
              : 0;
            return (
              <div className="forecast-print-coverage-row" key={item.priority}>
                <span>{item.priority}</span>
                <div className="forecast-print-coverage-detail">
                  <div className="hazard-print-bar-track"><i style={{ width: `${percentage}%` }} /></div>
                  <strong>{item.forecasted_site_count}/{item.site_count}</strong>
                </div>
              </div>
            );
          })}
        </div>
        <p className="hazard-print-caption">Forecasted sites / tracked sites.</p>
      </ChartCard>

      <ChartCard title="Average peak precipitation chance">
        <PrintBarRows items={metrics.priority_breakdown
          .filter(item => item.average_peak_precipitation !== null)
          .map(item => ({
            label: item.priority,
            value: clampPercent(item.average_peak_precipitation ?? 0),
            display: `${clampPercent(item.average_peak_precipitation ?? 0).toFixed(0)}%`,
          }))} maximum={100} />
        <p className="hazard-print-caption">
          Average of each forecasted site’s highest daily NWS precipitation probability; {metrics.precipitation_site_count} sites have a nonzero chance.
        </p>
      </ChartCard>

      <ChartCard title="Forecast-text condition mentions">
        <PrintBarRows items={mentions} />
        <p className="hazard-print-caption">Unique sites whose NWS forecast text includes these terms; categories can overlap and are not severity scores.</p>
      </ChartCard>

      <ChartCard title={`SPC categorical outlook · ${metrics.spc?.status ?? "unavailable"}`}>
        {metrics.spc
          ? <PrintBarRows items={spcCategories} />
          : <p className="hazard-print-empty">No selected-day SPC summary is available.</p>}
        {metrics.spc && <p className="hazard-print-caption">Point-in-polygon matches for authorized site coordinates; outlook context, not facility-specific odds.</p>}
      </ChartCard>

      <ChartCard title="SPC hazard probabilities and significant areas">
        {metrics.spc
          ? <div className="forecast-print-spc-list">
            {spcHazards.map(hazard => (
              <div key={hazard.name}>
                <PrintBarRows items={[{
                  label: hazard.name,
                  value: clampPercent(hazard.maximum_probability ?? 0),
                  display: hazard.maximum_probability === null ? "N/A" : `${clampPercent(hazard.maximum_probability).toFixed(0)}%`,
                }]} maximum={100} />
                <p className="hazard-print-caption">
                  {hazard.probability_site_count} probability-area matches · {hazard.significant_hatch_site_count} significant-area matches · {hazard.status}
                </p>
              </div>
            ))}
          </div>
          : <p className="hazard-print-empty">No selected-day SPC hazard products are available.</p>}
      </ChartCard>
    </div>
  );
}

function ChartCard({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="hazard-print-chart-card">
      <h3>{title}</h3>
      {children}
    </div>
  );
}

function PrintBarRows({ items, maximum }: { items: BarItem[]; maximum?: number }) {
  const visible = items.slice(0, 8);
  const scale = maximum ?? Math.max(1, ...visible.map(item => item.value));
  if (visible.length === 0) return <p className="hazard-print-empty">No matching records.</p>;

  return (
    <div className="hazard-print-bars">
      {visible.map(item => (
        <div className="hazard-print-bar-row hazard-print-bar-row-wide forecast-print-bar-row" key={item.label}>
          <span title={item.label}>{item.label}</span>
          <div className="hazard-print-bar-track">
            <i style={{ width: `${Math.min(100, Math.max(item.value > 0 ? 2 : 0, item.value / scale * 100))}%` }} />
          </div>
          <strong>{item.display ?? item.value}</strong>
        </div>
      ))}
    </div>
  );
}

function clampPercent(value: number) {
  return Math.min(100, Math.max(0, Number.isFinite(value) ? value : 0));
}
