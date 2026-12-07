import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

export type TrendSeries = { key: string; name: string; color: string; dashed?: boolean };

/** Theme-colored line chart for the risk trends; colors are CSS variables so it follows the active theme. */
export function TrendChart({ data, xKey, series, height = 260 }: { data: Record<string, string | number>[]; xKey: string; series: TrendSeries[]; height?: number }) {
  return (
    // A numeric height keeps ResponsiveContainer from rendering at its -1 initial size (Recharts warns on mount).
    <ResponsiveContainer width="100%" height={height}>
      <LineChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -12 }}>
        <CartesianGrid stroke="var(--border-primary)" strokeDasharray="3 4" vertical={false} />
        <XAxis dataKey={xKey} tick={{ fontSize: 11, fill: "var(--text-muted)" }} tickLine={false} axisLine={{ stroke: "var(--border-primary)" }} />
        <YAxis tick={{ fontSize: 11, fill: "var(--text-muted)" }} tickLine={false} axisLine={false} width={44} />
        <Tooltip
          contentStyle={{ background: "var(--bg-card)", border: "1px solid var(--border-primary)", borderRadius: 4, fontSize: 12, color: "var(--text-primary)" }}
          labelStyle={{ color: "var(--text-secondary)" }}
        />
        {series.length > 1 && <Legend iconType="plainline" wrapperStyle={{ fontSize: 11, color: "var(--text-secondary)" }} />}
        {series.map(item => (
          <Line key={item.key} type="monotone" dataKey={item.key} name={item.name} stroke={item.color} strokeWidth={2}
            strokeDasharray={item.dashed ? "5 5" : undefined} dot={{ r: 2.5 }} activeDot={{ r: 4 }} isAnimationActive={false} />
        ))}
      </LineChart>
    </ResponsiveContainer>
  );
}
