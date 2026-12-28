import { STABILITY_BANDS, stabilityBand } from "./infrastructure";

const CX = 100;
const CY = 100;
const R = 80;

/** Point on the gauge arc: 0% at the left end, 100% at the right. */
function arcPoint(percent: number) {
  const angle = Math.PI * (1 - percent / 100);
  return `${CX + R * Math.cos(angle)} ${CY - R * Math.sin(angle)}`;
}

/** Semicircle gauge with red/yellow/green bands (the value's band at full strength) and a needle at `percent`. */
export function StabilityGauge({ percent, name }: { percent: number; name: string }) {
  const band = stabilityBand(percent);
  return (
    <svg viewBox="0 0 200 112" className="mx-auto w-full max-w-56" role="img" aria-label={`${name}: ${percent.toFixed(2)}% over the last 24 hours, ${band.label}`}>
      {STABILITY_BANDS.map((item, index) => (
        <path key={item.label} d={`M ${arcPoint(index ? STABILITY_BANDS[index - 1].max : 0)} A ${R} ${R} 0 0 1 ${arcPoint(item.max)}`}
          fill="none" stroke={item.color} strokeWidth={14} opacity={item === band ? 1 : 0.28} />
      ))}
      {/* Tapered needle drawn pointing up, rotated to the value; its tip touches the band's inner edge. */}
      <polygon transform={`rotate(${percent * 1.8 - 90} ${CX} ${CY})`}
        points={`${CX},${CY - R + 7} ${CX + 5},${CY} ${CX},${CY + 10} ${CX - 5},${CY}`} fill="var(--text-primary)" />
      <circle cx={CX} cy={CY} r={7} fill="var(--text-primary)" />
      <circle cx={CX} cy={CY} r={3} fill="var(--bg-card)" />
      <text x={CX - R} y={CY + 12} textAnchor="middle" fontSize={9} fill="var(--text-muted)">0</text>
      <text x={CX + R} y={CY + 12} textAnchor="middle" fontSize={9} fill="var(--text-muted)">100</text>
    </svg>
  );
}
